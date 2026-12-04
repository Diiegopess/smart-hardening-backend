"""
Módulo de Dependencias para el Dominio de Autenticación y Control de Acceso.
"""

import uuid
from datetime import datetime, timezone
from typing import Callable
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
import redis.asyncio as redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.exceptions import InactiveUserError, InvalidTokenError
from app.auth.service import AuthService
from app.core.events.base import EventMetadata
from app.core.events.interfaces import IEventPublisher
from app.core.rbac.context import AuthenticatedUser
from app.core.rbac.dependencies import PermissionChecker
from app.core.security import decode_token
from app.infrastructure.brokers.factory import get_event_publisher
from app.infrastructure.cache.redis import get_redis
from app.infrastructure.db.database import get_db
from app.users.api import UsersAPI

security_bearer = HTTPBearer(auto_error=True)
REVOKED_TOKEN_KEY_PREFIX = "auth:revoked:"


def get_users_api(db: AsyncSession = Depends(get_db)) -> UsersAPI:
    return UsersAPI(db=db)


def get_event_metadata(request: Request) -> EventMetadata:
    """Extrae la IP real y el User-Agent desde las cabeceras HTTP."""
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        client_ip = forwarded_for.split(",")[0].strip()
    elif request.client and request.client.host:
        client_ip = request.client.host
    else:
        client_ip = "unknown"

    user_agent = request.headers.get("user-agent", "unknown")

    return EventMetadata(
        ip_address=client_ip,
        user_agent=user_agent
    )


def get_auth_service(
    db: AsyncSession = Depends(get_db),
    publisher: IEventPublisher = Depends(get_event_publisher),
    users_api: UsersAPI = Depends(get_users_api),
) -> AuthService:
    return AuthService(db=db, publisher=publisher, users_api=users_api)


async def get_current_user_id(
    auth: HTTPAuthorizationCredentials = Depends(security_bearer),
    cache_client: redis.Redis = Depends(get_redis),
) -> uuid.UUID:
    """Valida el JWT, comprueba su revocación y extrae el UUID del usuario."""
    token = auth.credentials
    try:
        payload = decode_token(token)
        user_id_str: str | None = payload.get("sub")
        token_id = payload.get("jti")
        expires_at = payload.get("exp")
        if (
            not isinstance(user_id_str, str)
            or not user_id_str
            or not isinstance(token_id, str)
            or not token_id
            or not isinstance(expires_at, (int, float))
            or payload.get("type") != "access"
        ):
            raise InvalidTokenError(
                message="El token no contiene claims válidos para una sesión de acceso."
            )
        user_id = uuid.UUID(user_id_str)
    except (jwt.PyJWTError, ValueError):
        raise InvalidTokenError(
            message="Credenciales de autenticación inválidas o expiradas."
        )

    if await cache_client.exists(f"{REVOKED_TOKEN_KEY_PREFIX}{token_id}"):
        raise InvalidTokenError(message="La sesión fue cerrada.")
    return user_id


async def revoke_access_token(token: str, cache_client: redis.Redis) -> None:
    """Revoca un JWT hasta su expiración para que no vuelva a autorizar solicitudes."""
    try:
        payload = decode_token(token)
    except jwt.PyJWTError as exc:
        raise InvalidTokenError(
            message="Credenciales de autenticación inválidas o expiradas."
        ) from exc

    token_id = payload.get("jti")
    expires_at = payload.get("exp")
    if not isinstance(token_id, str) or not token_id or not isinstance(
        expires_at, (int, float)
    ):
        raise InvalidTokenError(message="El token no contiene los identificadores requeridos.")

    ttl = int(expires_at - datetime.now(timezone.utc).timestamp())
    if ttl <= 0:
        raise InvalidTokenError(message="El token de autenticación expiró.")
    await cache_client.set(f"{REVOKED_TOKEN_KEY_PREFIX}{token_id}", "1", ex=ttl)


async def get_current_user(
    user_id: uuid.UUID = Depends(get_current_user_id),
    users_api: UsersAPI = Depends(get_users_api),
) -> AuthenticatedUser:
    """Resuelve la identidad usando EXCLUSIVAMENTE la fachada UsersAPI."""
    user_context = await users_api.get_authenticated_user_context(user_id)
    if not user_context:
        raise InactiveUserError(
            message="Usuario no encontrado o perfil inactivo."
        )
    return user_context


def require_permission(*permissions: str) -> Callable[..., AuthenticatedUser]:
    """
    Inyector de dependencia genérico para endpoints protegidos por RBAC.
    Acepta cualquier string de permiso de dominio (ej. 'clients:read', 'auth:manage_sessions').
    """
    checker = PermissionChecker(*permissions)

    async def dependency(
        current_user: AuthenticatedUser = Depends(get_current_user),
    ) -> AuthenticatedUser:
        return checker.verify(current_user)

    return dependency