import uuid
from unittest.mock import AsyncMock, Mock

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models import AuthCredential
from app.auth import service as auth_service_module
from app.auth.service import settings
from app.core.security import verify_password
from app.infrastructure.brokers.factory import get_event_publisher
from app.infrastructure.cache.redis import get_redis
from app.main import app
from app.auth.dependencies import get_current_user
from app.core.rbac.context import AuthenticatedUser
from app.users.models import User
from app.users.constants import USER_APPROVAL_APPROVED, USER_APPROVAL_PENDING


@pytest.mark.integration
@pytest.mark.anyio
async def test_google_oauth_links_existing_account_and_allows_login(
    async_client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
):
    user_id = uuid.uuid4()
    email = f"existing.google.user@{settings.ALLOWED_EMAIL_DOMAINS[0]}"
    google_id = "google-sub-existing-account"
    user = User(
        id=user_id,
        email=email,
        full_name="Existing Google User",
        is_active=True,
        is_superuser=False,
    )
    credential = AuthCredential(
        id=user_id,
        email=email,
        password_hash="existing-password-hash",
        google_id=None,
        is_active=True,
        is_email_verified=True,
    )
    user.credentials = credential
    db_session.add(user)
    await db_session.flush()

    monkeypatch.setattr(
        "app.auth.service.verify_google_token",
        lambda _token: {
            "sub": google_id,
            "email": email,
            "email_verified": True,
        },
    )
    log_info = Mock()
    monkeypatch.setattr(auth_service_module.logger, "info", log_info)
    publisher = AsyncMock()
    cache_client = AsyncMock()
    dependencies = (get_event_publisher, get_redis)
    previous_overrides = {
        dependency: app.dependency_overrides.get(dependency)
        for dependency in dependencies
    }
    app.dependency_overrides[get_event_publisher] = lambda: publisher
    app.dependency_overrides[get_redis] = lambda: cache_client

    try:
        response = await async_client.post(
            "/api/v1/auth/google",
            json={"id_token": "verified-google-token"},
        )
    finally:
        for dependency, previous_override in previous_overrides.items():
            if previous_override is None:
                app.dependency_overrides.pop(dependency, None)
            else:
                app.dependency_overrides[dependency] = previous_override

    await db_session.refresh(credential)
    assert response.status_code == 200, response.text
    assert response.json()["access_token"]
    assert response.json()["requires_password_setup"] is False
    assert credential.google_id == google_id
    assert credential.id == user_id
    log_info.assert_called_once_with(
        "[AUTH_LOGIN_SUCCESS] user_id=%s username=%s auth_provider=google",
        user_id,
        "Existing Google User",
    )
    publisher.publish.assert_awaited_once()
    published_event = publisher.publish.await_args.kwargs["event"]
    assert published_event.event_type == "auth.login_success"
    assert published_event.metadata.actor_id == str(user_id)
    cache_client.set.assert_awaited_once()


@pytest.mark.integration
@pytest.mark.anyio
async def test_google_registration_waits_for_admin_approval(
    async_client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
):
    email = f"google.disabled.user@{settings.ALLOWED_EMAIL_DOMAINS[0]}"
    google_id = "google-sub-disabled-user"
    admin_email = f"google.approval.admin@{settings.ALLOWED_EMAIL_DOMAINS[0]}"
    admin = User(
        id=uuid.uuid4(),
        email=admin_email,
        full_name="Approval Admin",
        is_active=True,
        is_superuser=True,
    )
    db_session.add(admin)
    await db_session.flush()
    monkeypatch.setattr(
        "app.auth.service.verify_google_token",
        lambda _token: {
            "sub": google_id,
            "email": email,
            "email_verified": True,
            "name": "Google Pending User",
        },
    )
    publisher = AsyncMock()
    cache_client = AsyncMock()
    email_service = AsyncMock()
    monkeypatch.setattr(
        "app.users.service.get_email_service",
        lambda: email_service,
    )
    previous_publisher = app.dependency_overrides.get(get_event_publisher)
    previous_cache = app.dependency_overrides.get(get_redis)
    app.dependency_overrides[get_event_publisher] = lambda: publisher
    app.dependency_overrides[get_redis] = lambda: cache_client

    try:
        response = await async_client.post(
            "/api/v1/auth/google",
            json={"id_token": "verified-google-token"},
        )
        user = await db_session.scalar(select(User).where(User.email == email))
        credential = await db_session.scalar(
            select(AuthCredential).where(AuthCredential.email == email)
        )
        assert response.status_code == 403
        assert response.json()["error"]["code"] == "USER_APPROVAL_PENDING"
        assert user is not None
        assert user.approval_status == USER_APPROVAL_PENDING
        assert user.is_active is False
        assert credential is not None
        assert credential.google_id == google_id
        assert credential.is_active is False
        assert credential.is_email_verified is True
        assert publisher.publish.await_count == 0

        password_response = await async_client.post(
            "/api/v1/auth/google/set-password",
            json={
                "id_token": "verified-google-token",
                "password": "Pending-google-password-123",
            },
        )
        await db_session.refresh(credential)
        assert password_response.status_code == 200, password_response.text
        assert verify_password(
            "Pending-google-password-123",
            credential.password_hash,
        )
        assert user.approval_status == USER_APPROVAL_PENDING
        assert user.is_active is False
        assert credential.is_active is False

        duplicate_password_response = await async_client.post(
            "/api/v1/auth/google/set-password",
            json={
                "id_token": "verified-google-token",
                "password": "Different-password-123",
            },
        )
        assert duplicate_password_response.status_code == 409
        assert (
            duplicate_password_response.json()["error"]["code"]
            == "PASSWORD_ALREADY_CONFIGURED"
        )

        pending_login_response = await async_client.post(
            "/api/v1/auth/login",
            json={
                "email": email,
                "password": "Pending-google-password-123",
            },
        )
        assert pending_login_response.status_code == 403
        assert pending_login_response.json()["error"]["code"] == "USER_APPROVAL_PENDING"

        app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
            id=admin.id,
            email=admin.email,
            is_superuser=True,
            permissions={"users:update"},
        )
        approval_response = await async_client.post(
            f"/api/v1/users/{user.id}/approve",
        )
        assert approval_response.status_code == 200, approval_response.text
        email_service.send.assert_awaited_once()
        approval_email = email_service.send.await_args.args[0]
        assert approval_email.to == email
        assert "aprobó tu cuenta" in approval_email.text_body
        publisher.reset_mock()

        local_login_response = await async_client.post(
            "/api/v1/auth/login",
            json={
                "email": email,
                "password": "Pending-google-password-123",
            },
        )
        login_response = await async_client.post(
            "/api/v1/auth/google",
            json={"id_token": "verified-google-token"},
        )
    finally:
        app.dependency_overrides.pop(get_current_user, None)
        if previous_publisher is None:
            app.dependency_overrides.pop(get_event_publisher, None)
        else:
            app.dependency_overrides[get_event_publisher] = previous_publisher
        if previous_cache is None:
            app.dependency_overrides.pop(get_redis, None)
        else:
            app.dependency_overrides[get_redis] = previous_cache

    await db_session.refresh(user)
    await db_session.refresh(credential)
    assert user.approval_status == USER_APPROVAL_APPROVED
    assert user.is_active is True
    assert credential.is_active is True
    assert local_login_response.status_code == 200, local_login_response.text
    assert login_response.status_code == 200, login_response.text
    assert login_response.json()["access_token"]
    assert publisher.publish.await_count == 2
    assert [
        call.kwargs["event"].event_type
        for call in publisher.publish.await_args_list
    ] == ["auth.login_success", "auth.login_success"]
    assert cache_client.set.await_count == 2


@pytest.mark.integration
@pytest.mark.anyio
async def test_google_oauth_rejects_email_outside_corporate_domain(
    async_client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(
        "app.auth.service.verify_google_token",
        lambda _token: {
            "sub": "google-sub-external-domain",
            "email": "external.user@not-allowed.example",
            "email_verified": True,
        },
    )
    publisher = AsyncMock()
    previous_publisher = app.dependency_overrides.get(get_event_publisher)
    app.dependency_overrides[get_event_publisher] = lambda: publisher

    try:
        response = await async_client.post(
            "/api/v1/auth/google",
            json={"id_token": "verified-google-token"},
        )
    finally:
        if previous_publisher is None:
            app.dependency_overrides.pop(get_event_publisher, None)
        else:
            app.dependency_overrides[get_event_publisher] = previous_publisher

    credential = await db_session.scalar(
        select(AuthCredential).where(
            AuthCredential.email == "external.user@not-allowed.example"
        )
    )
    assert response.status_code == 403
    assert credential is None
    publisher.publish.assert_not_awaited()
