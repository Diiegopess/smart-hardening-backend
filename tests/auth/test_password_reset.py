from unittest.mock import AsyncMock

import pytest
import respx
from httpx import AsyncClient, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.exceptions import CaptchaUnavailableError, InvalidCaptchaError
from app.auth.models import AuthCredential
from app.auth.service import settings, verify_recaptcha_v2
from app.core.security import verify_password
from app.infrastructure.cache.redis import get_redis
from app.main import app
from tests.support.factories.user_factory import UserFactory


@pytest.mark.integration
@pytest.mark.anyio
async def test_password_reset_email_can_change_password_once(
    async_client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
):
    user = await UserFactory.create_user(
        db_session,
        email="password.reset@example.com",
        password="previous-password-123",
    )
    cache_client = AsyncMock()
    cache_client.eval.side_effect = [str(user.id), None]
    email_service = AsyncMock()
    monkeypatch.setattr(
        "app.auth.service.verify_recaptcha_v2",
        AsyncMock(return_value=None),
    )
    monkeypatch.setattr(
        "app.auth.service.get_email_service",
        lambda: email_service,
    )
    previous_redis = app.dependency_overrides.get(get_redis)
    app.dependency_overrides[get_redis] = lambda: cache_client

    try:
        request_response = await async_client.post(
            "/api/v1/auth/forgot-password",
            json={
                "email": user.email,
                "recaptcha_token": "valid-recaptcha-token",
            },
        )
        email_service.send.assert_awaited_once()
        email_message = email_service.send.await_args.args[0]
        assert email_message.to == user.email
        assert "/reset-password#token=" in email_message.text_body
        token = (
            email_message.text_body.split("/reset-password#token=", maxsplit=1)[1]
            .split()[0]
        )

        reset_response = await async_client.post(
            "/api/v1/auth/reset-password",
            json={
                "token": token,
                "password": "new-password-123",
            },
        )
        login_response = await async_client.post(
            "/api/v1/auth/login",
            json={
                "email": user.email,
                "password": "new-password-123",
            },
        )
        replay_response = await async_client.post(
            "/api/v1/auth/reset-password",
            json={
                "token": token,
                "password": "another-password-123",
            },
        )
    finally:
        if previous_redis is None:
            app.dependency_overrides.pop(get_redis, None)
        else:
            app.dependency_overrides[get_redis] = previous_redis

    credential = await db_session.get(AuthCredential, user.id)
    assert request_response.status_code == 202
    assert request_response.json()["message"].startswith("Si existe una cuenta")
    assert reset_response.status_code == 200, reset_response.text
    assert login_response.status_code == 200, login_response.text
    assert login_response.json()["access_token"]
    assert replay_response.status_code == 401
    assert credential is not None and credential.password_hash is not None
    assert verify_password("new-password-123", credential.password_hash)
    assert cache_client.set.await_count == 2


@pytest.mark.integration
@pytest.mark.anyio
async def test_password_reset_does_not_reveal_unknown_email(
    async_client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
):
    cache_client = AsyncMock()
    email_service = AsyncMock()
    monkeypatch.setattr(
        "app.auth.service.verify_recaptcha_v2",
        AsyncMock(return_value=None),
    )
    monkeypatch.setattr(
        "app.auth.service.get_email_service",
        lambda: email_service,
    )
    previous_redis = app.dependency_overrides.get(get_redis)
    app.dependency_overrides[get_redis] = lambda: cache_client

    try:
        response = await async_client.post(
            "/api/v1/auth/forgot-password",
            json={
                "email": "not.registered@example.com",
                "recaptcha_token": "valid-recaptcha-token",
            },
        )
    finally:
        if previous_redis is None:
            app.dependency_overrides.pop(get_redis, None)
        else:
            app.dependency_overrides[get_redis] = previous_redis

    assert response.status_code == 202
    assert "Si existe una cuenta" in response.json()["message"]
    email_service.send.assert_not_awaited()
    cache_client.set.assert_not_awaited()


@pytest.mark.integration
@pytest.mark.anyio
async def test_password_reset_rejects_invalid_recaptcha_without_sending_email(
    async_client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
):
    await UserFactory.create_user(
        db_session,
        email="captcha.failure@example.com",
    )
    email_service = AsyncMock()
    monkeypatch.setattr(
        "app.auth.service.verify_recaptcha_v2",
        AsyncMock(side_effect=InvalidCaptchaError()),
    )
    monkeypatch.setattr(
        "app.auth.service.get_email_service",
        lambda: email_service,
    )

    response = await async_client.post(
        "/api/v1/auth/forgot-password",
        json={
            "email": "captcha.failure@example.com",
            "recaptcha_token": "invalid-recaptcha-token",
        },
    )

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "INVALID_CAPTCHA"
    email_service.send.assert_not_awaited()


@pytest.mark.anyio
async def test_recaptcha_v2_accepts_successful_checkbox_response(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(settings, "RECAPTCHA_V2_SECRET_KEY", "test-secret")

    with respx.mock(
        assert_all_called=True,
        base_url="https://www.google.com",
    ) as router:
        router.post("/recaptcha/api/siteverify").mock(
            return_value=Response(
                200,
                json={"success": True},
            )
        )
        await verify_recaptcha_v2("valid-token")

    with respx.mock(base_url="https://www.google.com") as router:
        router.post("/recaptcha/api/siteverify").mock(
            return_value=Response(200, json={"success": False})
        )
        with pytest.raises(InvalidCaptchaError):
            await verify_recaptcha_v2("invalid-token")


@pytest.mark.anyio
async def test_recaptcha_v2_requires_backend_secret(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(settings, "RECAPTCHA_V2_SECRET_KEY", "")
    with pytest.raises(CaptchaUnavailableError):
        await verify_recaptcha_v2("token")
