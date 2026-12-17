"""
Módulo de Routers HTTP para el Dominio de Autenticación.
"""

from typing import Any
import uuid
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import redis.asyncio as redis

from app.auth.dependencies import (
    get_auth_service,
    get_current_user_id,
    get_event_metadata,
    get_users_api,
    revoke_access_token,
)
from app.auth.exceptions import InactiveUserError, InvalidTokenError
from app.auth.tokens import (
    consume_refresh_token,
    issue_token_pair,
)
from app.auth.schemas import (
    CompletePasswordResetRequest,
    GoogleAuthRequest,
    GoogleSetPasswordRequest,
    LoginRequest,
    PasswordResetRequest,
    SetPasswordRequest,
    TokenResponse,
)
from app.core.events.base import EventMetadata
from app.core.config import settings
from app.infrastructure.cache.redis import get_redis
from app.users.api import UsersAPI

router = APIRouter(prefix="/auth", tags=["Auth"])
optional_bearer = HTTPBearer(auto_error=False)
REFRESH_COOKIE_PATH = f"{settings.API_V1_STR.rstrip('/')}/auth"


def _validate_cookie_request_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    allowed_origins = {
        configured_origin.rstrip("/")
        for configured_origin in settings.BACKEND_CORS_ORIGINS
    }
    if origin is None or origin.rstrip("/") not in allowed_origins:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Origen no permitido para esta operación de sesión.",
        )


def _set_refresh_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=settings.AUTH_REFRESH_COOKIE_NAME,
        value=token,
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60,
        path=REFRESH_COOKIE_PATH,
        secure=settings.AUTH_REFRESH_COOKIE_SECURE,
        httponly=True,
        samesite=settings.AUTH_REFRESH_COOKIE_SAMESITE,
    )


def _clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(
        key=settings.AUTH_REFRESH_COOKIE_NAME,
        path=REFRESH_COOKIE_PATH,
        secure=settings.AUTH_REFRESH_COOKIE_SECURE,
        httponly=True,
        samesite=settings.AUTH_REFRESH_COOKIE_SAMESITE,
    )


def _token_response_with_refresh_cookie(
    token_pair: dict[str, Any],
    response: Response,
) -> TokenResponse:
    _set_refresh_cookie(response, token_pair["refresh_token"])
    return TokenResponse(
        access_token=token_pair["access_token"],
        token_type=token_pair.get("token_type", "bearer"),
        requires_password_setup=token_pair.get("requires_password_setup", False),
    )


@router.post(
    "/forgot-password",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Solicitar un enlace para restablecer la contraseña",
)
async def request_password_reset(
    data: PasswordResetRequest,
    auth_service: Any = Depends(get_auth_service),
    cache_client: redis.Redis = Depends(get_redis),
) -> dict[str, str]:
    await auth_service.request_password_reset(data, cache_client)
    return {
        "message": (
            "Si existe una cuenta activa con ese correo, recibirás un enlace "
            "para restablecer tu contraseña."
        )
    }


@router.post(
    "/reset-password",
    status_code=status.HTTP_200_OK,
    summary="Restablecer contraseña usando el enlace recibido por correo",
)
async def complete_password_reset(
    data: CompletePasswordResetRequest,
    auth_service: Any = Depends(get_auth_service),
    cache_client: redis.Redis = Depends(get_redis),
) -> dict[str, str]:
    await auth_service.complete_password_reset(data, cache_client)
    return {"message": "La contraseña se restableció correctamente."}


@router.post(
    "/set-password",
    status_code=status.HTTP_200_OK,
    summary="Crear contraseña para una cuenta autenticada que aún no tiene una",
)
async def set_authenticated_user_password(
    data: SetPasswordRequest,
    user_id: uuid.UUID = Depends(get_current_user_id),
    auth_service: Any = Depends(get_auth_service),
) -> dict[str, str]:
    await auth_service.set_password_for_authenticated_user(
        user_id=user_id,
        password=data.password,
    )
    return {"message": "La contraseña quedó configurada correctamente."}


@router.post(
    "/google/set-password",
    status_code=status.HTTP_200_OK,
    summary="Crear una contraseña para una cuenta Google pendiente de aprobación",
)
async def set_google_pending_user_password(
    data: GoogleSetPasswordRequest,
    auth_service: Any = Depends(get_auth_service),
) -> dict[str, str]:
    await auth_service.set_password_for_google_pending_user(
        token=data.id_token,
        password=data.password,
    )
    return {"message": "La contraseña quedó configurada correctamente."}


# --- 2. ENDPOINT: LOGIN LOCAL ---
@router.post(
    "/login",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Inicio de sesión local",
)
async def login_local(
    credentials: LoginRequest,
    response: Response,
    auth_service: Any = Depends(get_auth_service),
    metadata: EventMetadata = Depends(get_event_metadata),
    cache_client: redis.Redis = Depends(get_redis),
) -> Any:
    account = await auth_service.authenticate_user(
        email=credentials.email,
        password=credentials.password,
        metadata=metadata,
    )

    token_pair = await issue_token_pair(
        account.id,
        account.email,
        cache_client,
        requires_password_setup=account.password_hash is None,
    )
    return _token_response_with_refresh_cookie(token_pair, response)


# --- 3. ENDPOINT: LOGIN CON GOOGLE OAUTH 2.0 ---
@router.post(
    "/google",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Inicio de sesión / Registro con Google",
)
async def login_google(
    google_data: GoogleAuthRequest,
    response: Response,
    auth_service: Any = Depends(get_auth_service),
    metadata: EventMetadata = Depends(get_event_metadata),
    cache_client: redis.Redis = Depends(get_redis),
) -> Any:
    account = await auth_service.authenticate_google_user(
        token=google_data.id_token,
        metadata=metadata,
    )

    token_pair = await issue_token_pair(
        account.id,
        account.email,
        cache_client,
        requires_password_setup=account.password_hash is None,
    )
    return _token_response_with_refresh_cookie(token_pair, response)


@router.post(
    "/refresh",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Renovar access token usando un refresh token de un solo uso",
)
async def refresh_tokens(
    request: Request,
    response: Response,
    cache_client: redis.Redis = Depends(get_redis),
    users_api: UsersAPI = Depends(get_users_api),
) -> TokenResponse:
    _validate_cookie_request_origin(request)
    refresh_token = request.cookies.get(settings.AUTH_REFRESH_COOKIE_NAME)
    if not refresh_token:
        raise InvalidTokenError("No hay un refresh token de sesión disponible.")
    user_id = await consume_refresh_token(refresh_token, cache_client)
    profile = await users_api.get_user_by_id(user_id)
    if profile is None or not await users_api.is_user_active(user_id):
        raise InactiveUserError()
    token_pair = await issue_token_pair(
        user_id,
        profile.email,
        cache_client,
        requires_password_setup=not profile.has_password,
    )
    return _token_response_with_refresh_cookie(token_pair, response)


# --- 4. ENDPOINT: LOGOUT ---
@router.post(
    "/logout",
    status_code=status.HTTP_200_OK,
    summary="Cierre de sesión",
)
async def logout(
    request: Request,
    response: Response,
    auth_service: Any = Depends(get_auth_service),
    metadata: EventMetadata = Depends(get_event_metadata),
    cache_client: redis.Redis = Depends(get_redis),
    auth: HTTPAuthorizationCredentials | None = Depends(
        optional_bearer
    ),
) -> dict[str, str]:
    _validate_cookie_request_origin(request)
    refresh_token = request.cookies.get(settings.AUTH_REFRESH_COOKIE_NAME)
    user_id: uuid.UUID | None = None
    access_token_is_valid = False
    if auth is not None:
        try:
            user_id = await get_current_user_id(auth, cache_client)
            access_token_is_valid = True
        except InvalidTokenError:
            if not refresh_token:
                raise

    refresh_user_id: uuid.UUID | None = None
    if refresh_token:
        refresh_user_id = await consume_refresh_token(
            refresh_token, cache_client
        )
        if user_id is not None and refresh_user_id != user_id:
            raise InvalidTokenError(
                "El refresh token no pertenece a la sesión de acceso indicada."
            )
        user_id = refresh_user_id

    if user_id is None:
        raise InvalidTokenError("Se requiere una sesión válida para cerrar sesión.")

    if auth is not None and access_token_is_valid:
        await revoke_access_token(auth.credentials, cache_client)

    await auth_service.logout_user(user_id=str(user_id), metadata=metadata)
    _clear_refresh_cookie(response)
    return {"message": "Sesión cerrada exitosamente."}