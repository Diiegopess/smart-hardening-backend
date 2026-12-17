from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock
import uuid

import jwt
import pytest
from fastapi.security import HTTPAuthorizationCredentials
from httpx import ASGITransport, AsyncClient

from app.auth.dependencies import (
    get_auth_service,
    get_current_user_id,
    get_event_metadata,
    revoke_access_token,
)
from app.auth.exceptions import InvalidTokenError
from app.auth.tokens import consume_refresh_token, issue_token_pair
from app.core.config import settings
from app.core.security import create_access_token
from app.infrastructure.cache.redis import get_redis
from app.main import app


class FakeRedis:
    def __init__(self):
        self.keys = {}
        self.expirations = {}

    async def exists(self, key):
        return key in self.keys

    async def set(self, key, value, ex):
        self.keys[key] = value
        self.expirations[key] = ex

    async def eval(self, script, number_of_keys, key):
        return self.keys.pop(key, None)

    async def delete(self, key):
        return int(self.keys.pop(key, None) is not None)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_logout_revokes_token_until_expiry():
    redis = FakeRedis()
    user_id = uuid.uuid4()
    token = create_access_token(
        subject=str(user_id),
        expires_delta=timedelta(minutes=5),
    )
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)

    assert await get_current_user_id(credentials, redis) == user_id

    await revoke_access_token(token, redis)

    with pytest.raises(InvalidTokenError, match="La sesión fue cerrada"):
        await get_current_user_id(credentials, redis)
    assert next(iter(redis.expirations.values())) > 0


@pytest.mark.unit
@pytest.mark.asyncio
async def test_tokens_without_jti_are_rejected():
    redis = FakeRedis()
    user_id = uuid.uuid4()
    token = jwt.encode(
        {"sub": str(user_id), "exp": datetime.now(timezone.utc) + timedelta(minutes=5)},
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)

    with pytest.raises(InvalidTokenError):
        await get_current_user_id(credentials, redis)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_refresh_token_is_rotated_and_cannot_be_reused():
    redis = FakeRedis()
    user_id = uuid.uuid4()

    token_pair = await issue_token_pair(user_id, "refresh@example.com", redis)

    assert await consume_refresh_token(token_pair["refresh_token"], redis) == user_id
    with pytest.raises(InvalidTokenError, match="ya fue usado o revocado"):
        await consume_refresh_token(token_pair["refresh_token"], redis)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_access_token_cannot_be_used_as_refresh_token():
    redis = FakeRedis()
    token = create_access_token(subject=str(uuid.uuid4()))

    with pytest.raises(InvalidTokenError):
        await consume_refresh_token(token, redis)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_logout_can_revoke_refresh_token_when_access_token_expired():
    cache_client = FakeRedis()
    user_id = uuid.uuid4()
    pair = await issue_token_pair(user_id, "expired@example.com", cache_client)
    expired_access_token = create_access_token(
        subject=str(user_id),
        expires_delta=timedelta(seconds=-1),
    )
    auth_service = AsyncMock()
    previous_overrides = {
        dependency: app.dependency_overrides.get(dependency)
        for dependency in (get_auth_service, get_event_metadata, get_redis)
    }
    app.dependency_overrides[get_auth_service] = lambda: auth_service
    app.dependency_overrides[get_event_metadata] = lambda: None
    app.dependency_overrides[get_redis] = lambda: cache_client

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(
            transport=transport,
            base_url="http://testserver",
            cookies={settings.AUTH_REFRESH_COOKIE_NAME: pair["refresh_token"]},
        ) as async_client:
            response = await async_client.post(
                "/api/v1/auth/logout",
                headers={
                    "Authorization": f"Bearer {expired_access_token}",
                    "Origin": settings.BACKEND_CORS_ORIGINS[0],
                },
            )
    finally:
        for dependency, previous_override in previous_overrides.items():
            if previous_override is None:
                app.dependency_overrides.pop(dependency, None)
            else:
                app.dependency_overrides[dependency] = previous_override

    assert response.status_code == 200, response.text
    assert settings.AUTH_REFRESH_COOKIE_NAME in response.headers["set-cookie"]
    assert "max-age=0" in response.headers["set-cookie"].lower()
    auth_service.logout_user.assert_awaited_once_with(
        user_id=str(user_id),
        metadata=None,
    )
    assert cache_client.keys == {}


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "overrides",
    [
        {"type": "refresh"},
        {"sub": ["not", "a", "uuid"]},
    ],
    ids=["wrong-token-purpose", "malformed-subject"],
)
async def test_current_user_id_rejects_wrong_token_purpose_and_malformed_subject(
    overrides,
):
    redis = FakeRedis()
    claims = {
        "sub": str(uuid.uuid4()),
        "jti": "test-token-id",
        "type": "access",
        "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
    }
    claims.update(overrides)
    token = jwt.encode(claims, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)

    with pytest.raises(InvalidTokenError):
        await get_current_user_id(credentials, redis)
