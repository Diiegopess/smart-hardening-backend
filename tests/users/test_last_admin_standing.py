from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.core.rbac.context import AuthenticatedUser
from app.infrastructure.brokers.factory import get_event_publisher
from app.main import app
from app.users.models import Role
from tests.support.factories.user_factory import UserFactory


@pytest.mark.integration
@pytest.mark.anyio
@pytest.mark.parametrize(
    "update_payload",
    [
        {"is_active": False},
        {"is_superuser": False},
    ],
    ids=["deactivate-only-admin", "demote-only-admin"],
)
async def test_api_rejects_removing_the_only_active_admin(
    async_client: AsyncClient,
    db_session: AsyncSession,
    update_payload: dict[str, bool],
):
    admin = await UserFactory.create_user(
        db_session,
        email="only.active.admin@example.com",
        is_superuser=True,
    )
    publisher = AsyncMock()
    previous_user = app.dependency_overrides.get(get_current_user)
    previous_publisher = app.dependency_overrides.get(get_event_publisher)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=admin.id,
        email=admin.email,
        is_superuser=True,
        permissions={"users:update"},
    )
    app.dependency_overrides[get_event_publisher] = lambda: publisher

    try:
        response = await async_client.patch(
            f"/api/v1/users/{admin.id}",
            json=update_payload,
        )
        await db_session.refresh(admin)
    finally:
        if previous_user is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous_user
        if previous_publisher is None:
            app.dependency_overrides.pop(get_event_publisher, None)
        else:
            app.dependency_overrides[get_event_publisher] = previous_publisher

    expected_status = 403 if "is_superuser" in update_payload else 400
    assert response.status_code == expected_status, response.text
    assert admin.is_active is True
    assert admin.is_superuser is True
    publisher.publish.assert_not_awaited()


@pytest.mark.integration
@pytest.mark.anyio
async def test_api_rejects_removing_the_only_admin_role(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    admin_role = await db_session.scalar(select(Role).where(Role.name == "ADMIN"))
    if admin_role is None:
        admin_role = await UserFactory.create_role(db_session, name="ADMIN")
    user_role = await UserFactory.create_role(db_session)
    actor = await UserFactory.create_user(
        db_session,
        email="role.manager@example.com",
    )
    admin = await UserFactory.create_user(
        db_session,
        email="role.admin@example.com",
        roles=[admin_role],
    )
    publisher = AsyncMock()
    previous_user = app.dependency_overrides.get(get_current_user)
    previous_publisher = app.dependency_overrides.get(get_event_publisher)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=actor.id,
        email=actor.email,
        permissions={"users:assign_role"},
    )
    app.dependency_overrides[get_event_publisher] = lambda: publisher

    try:
        response = await async_client.post(
            f"/api/v1/users/{admin.id}/roles",
            json={"role_names": [user_role.name]},
        )
        await db_session.refresh(admin)
    finally:
        if previous_user is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous_user
        if previous_publisher is None:
            app.dependency_overrides.pop(get_event_publisher, None)
        else:
            app.dependency_overrides[get_event_publisher] = previous_publisher

    assert response.status_code == 400, response.text
    assert [role.name for role in admin.roles] == ["ADMIN"]
    publisher.publish.assert_not_awaited()
