"""Token pair issuance and single-use refresh token lifecycle."""

from datetime import datetime, timedelta, timezone
from typing import Any
import uuid

import jwt
import redis.asyncio as redis

from app.auth.exceptions import InvalidTokenError, InactiveUserError
from app.core.config import settings
from app.core.security import create_access_token, create_refresh_token, decode_token

REFRESH_TOKEN_KEY_PREFIX = "auth:refresh:"
PASSWORD_RESET_TOKEN_TYPE = "password_reset"
PASSWORD_RESET_TOKEN_KEY_PREFIX = "auth:password_reset:"
CONSUME_PASSWORD_RESET_TOKEN_SCRIPT = """
local value = redis.call('GET', KEYS[1])
if value then
  redis.call('DEL', KEYS[1])
end
return value
"""
CONSUME_REFRESH_TOKEN_SCRIPT = """
local value = redis.call('GET', KEYS[1])
if value then
  redis.call('DEL', KEYS[1])
end
return value
"""


async def issue_token_pair(
    user_id: uuid.UUID | str,
    email: str,
    cache_client: redis.Redis,
    *,
    requires_password_setup: bool = False,
) -> dict[str, Any]:
    access_token = create_access_token(
        subject=str(user_id),
        extra_claims={"email": email},
    )
    refresh_token = create_refresh_token(subject=str(user_id))
    payload = decode_token(refresh_token)
    token_id = payload.get("jti")
    expires_at = payload.get("exp")
    if not isinstance(token_id, str) or not isinstance(expires_at, (int, float)):
        raise InvalidTokenError("No se pudieron crear los identificadores del refresh token.")

    ttl = int(expires_at - datetime.now(timezone.utc).timestamp())
    if ttl <= 0:
        raise InvalidTokenError("La duración configurada para el refresh token no es válida.")
    await cache_client.set(
        f"{REFRESH_TOKEN_KEY_PREFIX}{token_id}",
        str(user_id),
        ex=ttl,
    )
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "requires_password_setup": requires_password_setup,
    }


def create_password_reset_token(
    user_id: uuid.UUID,
    email: str,
) -> tuple[str, str, int]:
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(
        minutes=settings.PASSWORD_SETUP_TOKEN_EXPIRE_MINUTES
    )
    token_id = uuid.uuid4().hex
    token = jwt.encode(
        {
            "iat": now,
            "exp": expires_at,
            "sub": str(user_id),
            "email": email,
            "type": PASSWORD_RESET_TOKEN_TYPE,
            "jti": token_id,
        },
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )
    ttl = int((expires_at - now).total_seconds())
    return token, token_id, ttl


def decode_password_reset_token(token: str) -> tuple[uuid.UUID, str, str]:
    try:
        payload = decode_token(token)
        subject = payload.get("sub")
        email = payload.get("email")
        token_id = payload.get("jti")
        if (
            payload.get("type") != PASSWORD_RESET_TOKEN_TYPE
            or not isinstance(subject, str)
            or not isinstance(email, str)
            or not isinstance(token_id, str)
        ):
            raise InvalidTokenError("El enlace para restablecer la contraseña no es válido.")
        return uuid.UUID(subject), email, token_id
    except (jwt.PyJWTError, ValueError) as exc:
        raise InvalidTokenError(
            "El enlace para restablecer la contraseña es inválido o ha expirado."
        ) from exc


def _validated_refresh_claims(token: str) -> tuple[str, str]:
    try:
        payload = decode_token(token)
        subject = payload.get("sub")
        token_id = payload.get("jti")
        expires_at = payload.get("exp")
        if (
            payload.get("type") != "refresh"
            or not isinstance(subject, str)
            or not isinstance(token_id, str)
            or not isinstance(expires_at, (int, float))
        ):
            raise InvalidTokenError("El token no es un refresh token válido.")
        uuid.UUID(subject)
        return subject, token_id
    except (jwt.PyJWTError, ValueError) as exc:
        raise InvalidTokenError("El refresh token es inválido o ha expirado.") from exc


async def consume_refresh_token(
    token: str,
    cache_client: redis.Redis,
) -> uuid.UUID:
    subject, token_id = _validated_refresh_claims(token)
    stored_user_id: Any = await cache_client.eval(
        CONSUME_REFRESH_TOKEN_SCRIPT,
        1,
        f"{REFRESH_TOKEN_KEY_PREFIX}{token_id}",
    )
    if isinstance(stored_user_id, bytes):
        stored_user_id = stored_user_id.decode("utf-8")
    if stored_user_id != subject:
        raise InvalidTokenError("El refresh token ya fue usado o revocado.")
    return uuid.UUID(subject)


async def revoke_refresh_token(
    token: str,
    cache_client: redis.Redis,
) -> None:
    _, token_id = _validated_refresh_claims(token)
    await cache_client.delete(f"{REFRESH_TOKEN_KEY_PREFIX}{token_id}")
