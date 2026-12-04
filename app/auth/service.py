"""
Módulo de Servicios para el Dominio de Autenticación.

Gestiona la autenticación local y de Google para cuentas previamente provisionadas.
"""

import logging
import uuid
from functools import partial
from typing import Protocol
import httpx
from google.auth.exceptions import TransportError
from google.auth.transport import requests
from google.oauth2 import id_token
from requests import Session
from requests.adapters import HTTPAdapter
from starlette.concurrency import run_in_threadpool
from urllib3.util.retry import Retry
import redis.asyncio as redis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.exceptions import (
    CaptchaUnavailableError,
    GoogleAuthUnavailableError,
    GoogleDomainNotAllowedError,
    InactiveUserError,
    InvalidCaptchaError,
    InvalidCredentialsError,
    InvalidGoogleTokenError,
    InvalidTokenError,
    PasswordAlreadyConfiguredError,
    UserApprovalPendingError,
)
from app.auth.models import AuthCredential
from app.auth.schemas import (
    CompletePasswordResetRequest,
    PasswordResetRequest,
)
from app.auth.tokens import (
    CONSUME_PASSWORD_RESET_TOKEN_SCRIPT,
    PASSWORD_RESET_TOKEN_KEY_PREFIX,
    create_password_reset_token,
    decode_password_reset_token,
)
from app.core.config import settings
from app.core.events.base import DomainEvent, EventMetadata
from app.core.events.interfaces import IEventPublisher
from app.core.security import hash_password, verify_password
from app.infrastructure.email.factory import get_email_service
from app.infrastructure.email.templates.password_reset import (
    build_password_reset_email,
)
from app.users.constants import USER_APPROVAL_APPROVED, USER_APPROVAL_PENDING

logger = logging.getLogger(__name__)


class UserProfile(Protocol):
    id: uuid.UUID
    full_name: str | None
    is_active: bool
    approval_status: str


class UsersPort(Protocol):
    async def get_user_by_email(self, email: str) -> UserProfile | None: ...
    async def get_user_by_id(self, user_id: uuid.UUID) -> UserProfile | None: ...
    async def create_profile(
        self,
        user_id: uuid.UUID,
        email: str,
        full_name: str | None = None,
        is_active: bool = True,
        approval_status: str = USER_APPROVAL_APPROVED,
        is_superuser: bool = False,
        role_names: list[str] | None = None,
    ) -> UserProfile: ...


def verify_google_token(token: str) -> dict | None:
    """Verifica la firma y validez de un ID Token emitido por Google."""
    try:
        with Session() as session:
            session.mount("https://", HTTPAdapter(max_retries=Retry(
                total=2,
                backoff_factor=0.25,
                allowed_methods=frozenset({"GET"}),
                status_forcelist=(429, 500, 502, 503, 504),
                respect_retry_after_header=False,
            )))
            request = partial(requests.Request(session=session), timeout=5)
            return id_token.verify_oauth2_token(
                token,
                request,
                settings.GOOGLE_CLIENT_ID,
            )
    except TransportError as exc:
        logger.exception("No se pudieron obtener los certificados de Google.")
        raise GoogleAuthUnavailableError() from exc
    except ValueError:
        return None


async def verify_recaptcha_v2(token: str) -> None:
    if not settings.RECAPTCHA_V2_SECRET_KEY:
        raise CaptchaUnavailableError()

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.post(
                "https://www.google.com/recaptcha/api/siteverify",
                data={
                    "secret": settings.RECAPTCHA_V2_SECRET_KEY,
                    "response": token,
                },
            )
            response.raise_for_status()
            result = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        logger.exception("No se pudo verificar el token reCAPTCHA v2.")
        raise CaptchaUnavailableError() from exc

    if not isinstance(result, dict):
        raise CaptchaUnavailableError()
    if result.get("success") is not True:
        raise InvalidCaptchaError()


class AuthService:
    """Servicio que encapsula las operaciones de autenticación y emisión de eventos."""

    def __init__(
        self,
        db: AsyncSession,
        publisher: IEventPublisher,
        users_api: UsersPort,
    ):
        self.db = db
        self.publisher = publisher
        self.users_api = users_api

    async def request_password_reset(
        self,
        data: PasswordResetRequest,
        cache_client: redis.Redis,
    ) -> None:
        await verify_recaptcha_v2(data.recaptcha_token)
        credential = await self.db.scalar(
            select(AuthCredential).where(
                func.lower(AuthCredential.email) == data.email.lower()
            )
        )
        if credential is None or not credential.is_active:
            return

        profile = await self.users_api.get_user_by_id(credential.id)
        if (
            profile is None
            or not profile.is_active
            or profile.approval_status != USER_APPROVAL_APPROVED
        ):
            return

        reset_token, token_id, ttl = create_password_reset_token(
            credential.id,
            credential.email,
        )
        await cache_client.set(
            f"{PASSWORD_RESET_TOKEN_KEY_PREFIX}{token_id}",
            str(credential.id),
            ex=ttl,
        )
        message = build_password_reset_email(
            email=credential.email,
            full_name=profile.full_name,
            reset_token=reset_token,
        )
        await get_email_service().send(message)

    async def complete_password_reset(
        self,
        data: CompletePasswordResetRequest,
        cache_client: redis.Redis,
    ) -> None:
        user_id, token_email, token_id = decode_password_reset_token(data.token)
        credential = await self.db.scalar(
            select(AuthCredential)
            .where(AuthCredential.id == user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        profile = await self.users_api.get_user_by_id(user_id)
        if (
            credential is None
            or credential.email != token_email
            or not credential.is_active
            or profile is None
            or not profile.is_active
            or profile.approval_status != USER_APPROVAL_APPROVED
        ):
            raise InvalidTokenError(
                message="El enlace ya fue utilizado o no corresponde a una cuenta activa."
            )

        stored_user_id = await cache_client.eval(
            CONSUME_PASSWORD_RESET_TOKEN_SCRIPT,
            1,
            f"{PASSWORD_RESET_TOKEN_KEY_PREFIX}{token_id}",
        )
        if isinstance(stored_user_id, bytes):
            stored_user_id = stored_user_id.decode("utf-8")
        if stored_user_id != str(user_id):
            raise InvalidTokenError(
                message="El enlace ya fue utilizado o ha expirado."
            )

        credential.password_hash = hash_password(data.password)
        credential.is_email_verified = True
        await self.db.commit()

    async def set_password_for_authenticated_user(
        self,
        user_id: uuid.UUID,
        password: str,
    ) -> None:
        credential = await self.db.scalar(
            select(AuthCredential)
            .where(AuthCredential.id == user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        profile = await self.users_api.get_user_by_id(user_id)
        if (
            credential is None
            or profile is None
            or not credential.is_active
            or not profile.is_active
            or profile.approval_status != USER_APPROVAL_APPROVED
        ):
            raise InactiveUserError()
        if credential.password_hash is not None:
            raise PasswordAlreadyConfiguredError()

        credential.password_hash = hash_password(password)
        credential.is_email_verified = True
        await self.db.commit()

    async def set_password_for_google_pending_user(
        self,
        token: str,
        password: str,
    ) -> None:
        id_info = await run_in_threadpool(verify_google_token, token)
        if (
            not id_info
            or not isinstance(id_info.get("sub"), str)
            or not isinstance(id_info.get("email"), str)
            or id_info.get("email_verified") is not True
        ):
            raise InvalidGoogleTokenError()

        google_id = id_info["sub"]
        email = id_info["email"]
        credential = await self.db.scalar(
            select(AuthCredential)
            .where(
                AuthCredential.google_id == google_id,
                func.lower(AuthCredential.email) == email.lower(),
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        profile = (
            await self.users_api.get_user_by_id(credential.id)
            if credential is not None
            else None
        )
        if (
            credential is None
            or profile is None
            or profile.approval_status != USER_APPROVAL_PENDING
            or credential.is_active
            or profile.is_active
        ):
            raise InvalidCredentialsError()
        if credential.password_hash is not None:
            raise PasswordAlreadyConfiguredError()

        credential.password_hash = hash_password(password)
        credential.is_email_verified = True
        await self.db.commit()

    async def authenticate_user(
        self,
        email: str,
        password: str,
        metadata: EventMetadata,
    ) -> AuthCredential:
        """
        Autentica credenciales locales y publica el evento 'auth.login_success' o 'auth.login_failed'.
        """
        stmt = select(AuthCredential).where(AuthCredential.email == email)
        result = await self.db.execute(stmt)
        account = result.scalar_one_or_none()

        if not account or not account.password_hash or not verify_password(password, account.password_hash):
            failed_event = DomainEvent(
                event_type="auth.login_failed",
                metadata=(
                    metadata.model_copy(update={"actor_id": str(account.id)})
                    if account
                    else metadata
                ),
                payload={"attempted_email": email, "reason": "invalid_credentials"},
            )
            await self.publisher.publish(stream_or_topic=settings.AUTH_STREAM_NAME, event=failed_event)
            raise InvalidCredentialsError()

        profile = await self.users_api.get_user_by_id(account.id)
        if (
            not account.is_active
            or profile is None
            or not profile.is_active
            or profile.approval_status != USER_APPROVAL_APPROVED
        ):
            raise UserApprovalPendingError()

        event = DomainEvent(
            event_type="auth.login_success",
            metadata=metadata.model_copy(update={"actor_id": str(account.id)}),
            payload={
                "user_id": str(account.id),
                "email": account.email,
                "auth_provider": "local",
            },
        )
        await self.publisher.publish(stream_or_topic=settings.AUTH_STREAM_NAME, event=event)
        username = (
            profile.full_name.strip()
            if profile and profile.full_name and profile.full_name.strip()
            else account.email.split("@", maxsplit=1)[0]
        )
        logger.info(
            "[AUTH_LOGIN_SUCCESS] user_id=%s username=%s auth_provider=local",
            account.id,
            username,
        )

        return account

    async def authenticate_google_user(
        self,
        token: str,
        metadata: EventMetadata,
    ) -> AuthCredential:
        """
        Valida el token de Google y deja las cuentas nuevas pendientes de aprobación.
        """
        id_info = await run_in_threadpool(verify_google_token, token)
        if not id_info:
            raise InvalidGoogleTokenError()

        google_id: str | None = id_info.get("sub")
        email: str | None = id_info.get("email")

        if not google_id or not email or id_info.get("email_verified") is not True:
            raise InvalidGoogleTokenError(
                message=(
                    "El token de Google debe contener un identificador, un correo "
                    "y tener el correo verificado."
                )
            )

        email_domain = email.rsplit("@", maxsplit=1)[-1].lower()
        if email_domain not in settings.ALLOWED_EMAIL_DOMAINS:
            allowed_domains = ", ".join(
                f"@{domain}" for domain in settings.ALLOWED_EMAIL_DOMAINS
            )
            raise GoogleDomainNotAllowedError(
                message=f"El inicio de sesión solo permite correos de: {allowed_domains}."
            )

        stmt_google = select(AuthCredential).where(AuthCredential.google_id == google_id)
        result_google = await self.db.execute(stmt_google)
        account = result_google.scalar_one_or_none()

        if not account:
            stmt_email = select(AuthCredential).where(AuthCredential.email == email)
            result_email = await self.db.execute(stmt_email)
            account = result_email.scalar_one_or_none()

            if account:
                existing_profile = await self.users_api.get_user_by_id(account.id)
                if existing_profile is None:
                    raise InvalidCredentialsError(
                        "No existe una cuenta habilitada para este correo."
                    )
                account.google_id = google_id
                account.is_email_verified = True
                self.db.add(account)
                await self.db.commit()
                await self.db.refresh(account)
            else:
                existing_profile = await self.users_api.get_user_by_email(email)
                if not existing_profile:
                    user_id = uuid.uuid4()
                    full_name = id_info.get("name")
                    if not isinstance(full_name, str):
                        full_name = None
                    existing_profile = await self.users_api.create_profile(
                        user_id=user_id,
                        email=email,
                        full_name=full_name,
                        is_active=False,
                        approval_status=USER_APPROVAL_PENDING,
                    )
                    account = AuthCredential(
                        id=existing_profile.id,
                        email=email,
                        google_id=google_id,
                        password_hash=None,
                        is_active=False,
                        is_email_verified=True,
                    )
                    self.db.add(account)
                    await self.db.commit()
                    await self.db.refresh(account)
                else:
                    account = AuthCredential(
                        id=existing_profile.id,
                        email=email,
                        google_id=google_id,
                        password_hash=None,
                        is_active=existing_profile.is_active,
                        is_email_verified=True,
                    )
                    self.db.add(account)
                    await self.db.commit()
                    await self.db.refresh(account)

        existing_profile = await self.users_api.get_user_by_id(account.id)
        if not existing_profile:
            raise InvalidCredentialsError(
                "No existe una cuenta habilitada para este correo."
            )
        if (
            not account.is_active
            or existing_profile is None
            or not existing_profile.is_active
            or existing_profile.approval_status != USER_APPROVAL_APPROVED
        ):
            raise UserApprovalPendingError()

        login_event = DomainEvent(
            event_type="auth.login_success",
            metadata=metadata.model_copy(update={"actor_id": str(account.id)}),
            payload={
                "user_id": str(account.id),
                "email": account.email,
                "auth_provider": "google",
            },
        )
        await self.publisher.publish(stream_or_topic=settings.AUTH_STREAM_NAME, event=login_event)
        username = (
            existing_profile.full_name.strip()
            if existing_profile
            and existing_profile.full_name
            and existing_profile.full_name.strip()
            else account.email.split("@", maxsplit=1)[0]
        )
        logger.info(
            "[AUTH_LOGIN_SUCCESS] user_id=%s username=%s auth_provider=google",
            account.id,
            username,
        )

        return account

    async def logout_user(self, user_id: uuid.UUID | str, metadata: EventMetadata) -> None:
        """
        Emite el evento de auditoría de cierre de sesión.
        """
        event = DomainEvent(
            event_type="auth.logout",
            metadata=metadata.model_copy(update={"actor_id": str(user_id)}),
            payload={"user_id": str(user_id)},
        )
        await self.publisher.publish(stream_or_topic=settings.AUTH_STREAM_NAME, event=event)