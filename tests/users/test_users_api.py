from unittest.mock import AsyncMock
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.core.rbac.context import AuthenticatedUser
from app.infrastructure.brokers.factory import get_event_publisher
from app.main import app
from app.users import router
from app.users.constants import USER_APPROVAL_APPROVED, USER_APPROVAL_PENDING
from app.users.models import User
from app.auth.models import AuthCredential
from tests.support.factories.user_factory import UserFactory
from tests.support.factories.client_factory import ClientFactory


@pytest.mark.integration
async def test_list_users_forwards_pagination_to_service(
    db_session: AsyncSession,
):
    get_multi = AsyncMock(return_value=[])
    service = AsyncMock()
    service.get_multi = get_multi
    current_user = AuthenticatedUser(
        id=uuid.uuid4(),
        email="reader@example.com",
        permissions={"users:read"},
    )

    await router.list_users(
        skip=20,
        limit=10,
        current_user=current_user,
        db=db_session,
        service=service,
    )

    get_multi.assert_awaited_once_with(
        db=db_session,
        skip=20,
        limit=10,
        include_superadmins=False,
    )


@pytest.mark.integration
@pytest.mark.anyio
async def test_user_list_hides_superadministrators_from_non_superusers(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    regular_user = await UserFactory.create_user(
        db_session,
        email="visible.user@example.com",
    )
    protected_role = await UserFactory.create_role(
        db_session,
        name="SUPERADMINISTRADOR",
    )
    superadmin = await UserFactory.create_user(
        db_session,
        email="hidden.superadmin@example.com",
        is_superuser=True,
        roles=[protected_role],
    )
    previous_user = app.dependency_overrides.get(get_current_user)

    try:
        app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
            id=uuid.uuid4(),
            email="admin@example.com",
            permissions={"users:read"},
        )
        regular_response = await async_client.get("/api/v1/users/")
        assert regular_response.status_code == 200, regular_response.text
        regular_ids = {user["id"] for user in regular_response.json()}
        assert str(regular_user.id) in regular_ids
        assert str(superadmin.id) not in regular_ids

        app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
            id=superadmin.id,
            email=superadmin.email,
            is_superuser=True,
            permissions={"users:read"},
        )
        superadmin_response = await async_client.get("/api/v1/users/")
        assert superadmin_response.status_code == 200, superadmin_response.text
        superadmin_ids = {user["id"] for user in superadmin_response.json()}
        assert str(superadmin.id) in superadmin_ids
    finally:
        if previous_user is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous_user


@pytest.mark.integration
@pytest.mark.anyio
async def test_superadministrator_cannot_be_modified_even_by_superadministrator(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    actor = await UserFactory.create_user(
        db_session,
        email="acting.superadmin@example.com",
        is_superuser=True,
    )
    protected_role = await UserFactory.create_role(
        db_session,
        name="SUPERADMINISTRADOR",
    )
    target = await UserFactory.create_user(
        db_session,
        email="immutable.superadmin@example.com",
        is_superuser=True,
        roles=[protected_role],
    )
    previous_user = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=actor.id,
        email=actor.email,
        is_superuser=True,
        permissions={"users:update", "users:assign_role"},
    )

    try:
        update_response = await async_client.patch(
            f"/api/v1/users/{target.id}",
            json={"full_name": "Changed Name"},
        )
        role_response = await async_client.post(
            f"/api/v1/users/{target.id}/roles",
            json={"role_names": ["USER"]},
        )
    finally:
        if previous_user is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous_user

    assert update_response.status_code == 400
    assert update_response.json()["error"]["code"] == "PROTECTED_SYSTEM_ROLE"
    assert role_response.status_code == 400
    assert role_response.json()["error"]["code"] == "PROTECTED_SYSTEM_ROLE"
    assert target.full_name == "Test User"
    assert target.is_superuser is True
    assert [role.name for role in target.roles] == ["SUPERADMINISTRADOR"]


@pytest.mark.integration
@pytest.mark.parametrize("query", ["skip=-1", "limit=0", "limit=101"])
async def test_list_users_rejects_out_of_range_pagination(
    async_client: AsyncClient,
    query: str,
):
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=uuid.uuid4(),
        email="reader@example.com",
        permissions={"users:read"},
    )
    try:
        response = await async_client.get(f"/api/v1/users/?{query}")
    finally:
        app.dependency_overrides.pop(get_current_user, None)

    assert response.status_code == 422


@pytest.mark.integration
async def test_update_endpoint_does_not_allow_non_superuser_to_promote_user(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    actor = await UserFactory.create_user(db_session, email="updater@example.com")
    target = await UserFactory.create_user(db_session, email="target@example.com")
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=actor.id,
        email=actor.email,
        permissions={"users:update"},
    )

    try:
        response = await async_client.patch(
            f"/api/v1/users/{target.id}",
            json={"is_superuser": True},
        )
    finally:
        app.dependency_overrides.pop(get_current_user, None)

    assert response.status_code == 403
    assert target.is_superuser is False


@pytest.mark.integration
@pytest.mark.anyio
async def test_reject_pending_user_removes_profile_and_credentials(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    admin = await UserFactory.create_user(
        db_session,
        email="approval.admin@example.com",
        is_superuser=True,
    )
    rejected_user = await UserFactory.create_user(
        db_session,
        email="rejected.google@example.com",
        is_active=False,
    )
    rejected_user.approval_status = USER_APPROVAL_PENDING
    await db_session.commit()
    rejected_user_id = rejected_user.id
    publisher = AsyncMock()
    previous_publisher = app.dependency_overrides.get(get_event_publisher)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=admin.id,
        email=admin.email,
        is_superuser=True,
        permissions={"users:update"},
    )
    app.dependency_overrides[get_event_publisher] = lambda: publisher

    try:
        response = await async_client.post(
            f"/api/v1/users/{rejected_user_id}/reject",
        )
    finally:
        app.dependency_overrides.pop(get_current_user, None)
        if previous_publisher is None:
            app.dependency_overrides.pop(get_event_publisher, None)
        else:
            app.dependency_overrides[get_event_publisher] = previous_publisher

    assert response.status_code == 204, response.text
    assert await db_session.get(User, rejected_user_id) is None
    assert await db_session.get(AuthCredential, rejected_user_id) is None
    publisher.publish.assert_awaited_once()


@pytest.mark.integration
@pytest.mark.anyio
async def test_reject_endpoint_only_removes_pending_users(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    admin = await UserFactory.create_user(
        db_session,
        email="approval.guard.admin@example.com",
        is_superuser=True,
    )
    approved_user = await UserFactory.create_user(
        db_session,
        email="approved.user@example.com",
    )
    assert approved_user.approval_status == USER_APPROVAL_APPROVED
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=admin.id,
        email=admin.email,
        is_superuser=True,
        permissions={"users:update"},
    )

    try:
        response = await async_client.post(
            f"/api/v1/users/{approved_user.id}/reject",
        )
    finally:
        app.dependency_overrides.pop(get_current_user, None)

    assert response.status_code == 409
    assert await db_session.get(User, approved_user.id) is not None


@pytest.mark.integration
@pytest.mark.anyio
async def test_current_profile_includes_assigned_tenant_ids(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    technician = await UserFactory.create_user(
        db_session,
        email="profile.technician@example.com",
    )
    assigned_client = await ClientFactory.create(
        db_session,
        name="Profile tenant",
        technicians=[technician],
    )
    previous_user = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=technician.id,
        email=technician.email,
        permissions={"clients:read"},
    )

    try:
        response = await async_client.get("/api/v1/users/me")
    finally:
        if previous_user is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous_user

    assert response.status_code == 200, response.text
    assert response.json()["assigned_client_ids"] == [str(assigned_client.id)]
    assert response.json()["has_password"] is True
