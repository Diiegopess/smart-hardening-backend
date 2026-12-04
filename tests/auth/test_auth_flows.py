import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import service as auth_service_module
from app.auth.exceptions import InvalidCredentialsError
from app.auth.service import AuthService
from app.core.events.base import EventMetadata
from app.users.constants import USER_APPROVAL_APPROVED
from app.users.api import UsersAPI
from tests.support.factories.user_factory import UserFactory


@pytest.mark.integration
async def test_local_login_authenticates_an_existing_user(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
):
    publisher = AsyncMock()
    service = AuthService(
        db=db_session, publisher=publisher, users_api=UsersAPI(db_session)
    )
    user = await UserFactory.create_user(
        db_session,
        email="existing.auth.user@example.com",
        full_name="Existing User",
        password="existing-password-123",
    )
    log_info = Mock()
    monkeypatch.setattr(auth_service_module.logger, "info", log_info)

    authenticated_credential = await service.authenticate_user(
        email=user.email,
        password="existing-password-123",
        metadata=EventMetadata(),
    )

    assert authenticated_credential.id == user.id
    log_info.assert_called_once_with(
        "[AUTH_LOGIN_SUCCESS] user_id=%s username=%s auth_provider=local",
        user.id,
        "Existing User",
    )
    assert [
        call.kwargs["event"].event_type for call in publisher.publish.await_args_list
    ] == ["auth.login_success"]
    published_event = publisher.publish.await_args.kwargs["event"]
    assert published_event.metadata.actor_id == str(user.id)


@pytest.mark.anyio
async def test_successful_local_login_records_actor_uuid(
    monkeypatch: pytest.MonkeyPatch,
):
    user_id = uuid.uuid4()
    account = SimpleNamespace(
        id=user_id,
        email="existing.auth.user@example.com",
        password_hash="stored-hash",
        is_active=True,
    )
    query_result = Mock()
    query_result.scalar_one_or_none.return_value = account
    db = Mock()
    db.execute = AsyncMock(return_value=query_result)
    publisher = AsyncMock()
    users_api = Mock()
    users_api.get_user_by_id = AsyncMock(
        return_value=SimpleNamespace(
            id=user_id,
            full_name="Existing User",
            is_active=True,
            approval_status=USER_APPROVAL_APPROVED,
        )
    )
    service = AuthService(db=db, publisher=publisher, users_api=users_api)
    monkeypatch.setattr(auth_service_module, "verify_password", lambda *_: True)

    await service.authenticate_user(
        email=account.email,
        password="correct-password",
        metadata=EventMetadata(),
    )

    login_event = publisher.publish.await_args.kwargs["event"]
    assert login_event.event_type == "auth.login_success"
    assert login_event.metadata.actor_id == str(user_id)


@pytest.mark.anyio
async def test_failed_login_for_registered_user_records_actor_uuid(
    monkeypatch: pytest.MonkeyPatch,
):
    user_id = uuid.uuid4()
    account = SimpleNamespace(
        id=user_id,
        email="existing.auth.user@example.com",
        password_hash="stored-hash",
    )
    query_result = Mock()
    query_result.scalar_one_or_none.return_value = account
    db = Mock()
    db.execute = AsyncMock(return_value=query_result)
    publisher = AsyncMock()
    service = AuthService(db=db, publisher=publisher, users_api=Mock())
    monkeypatch.setattr(auth_service_module, "verify_password", lambda *_: False)

    with pytest.raises(InvalidCredentialsError):
        await service.authenticate_user(
            email=account.email,
            password="wrong-password",
            metadata=EventMetadata(),
        )

    failed_event = publisher.publish.await_args.kwargs["event"]
    assert failed_event.event_type == "auth.login_failed"
    assert failed_event.metadata.actor_id == str(user_id)


@pytest.mark.anyio
async def test_logout_event_records_actor_uuid():
    user_id = uuid.uuid4()
    publisher = AsyncMock()
    service = AuthService(db=Mock(), publisher=publisher, users_api=Mock())
    metadata = EventMetadata()

    await service.logout_user(user_id=user_id, metadata=metadata)

    logout_event = publisher.publish.await_args.kwargs["event"]
    assert logout_event.event_type == "auth.logout"
    assert logout_event.metadata.actor_id == str(user_id)
    assert metadata.actor_id is None


@pytest.mark.anyio
async def test_manual_registration_endpoints_are_unavailable(
    async_client: AsyncClient,
):
    register_response = await async_client.post(
        "/api/v1/auth/register",
        json={
            "email": "manual.user@example.com",
            "password": "not-used-password",
        },
    )
    create_user_response = await async_client.post(
        "/api/v1/users/",
        json={"email": "manual.user@example.com", "role_names": ["USER"]},
    )

    assert register_response.status_code == 404
    assert create_user_response.status_code == 405
