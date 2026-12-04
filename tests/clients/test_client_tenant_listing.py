import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.core.rbac.context import AuthenticatedUser
from app.main import app
from tests.support.factories.client_factory import ClientFactory
from tests.support.factories.user_factory import UserFactory


@pytest.mark.integration
@pytest.mark.anyio
async def test_technician_client_list_and_detail_are_limited_to_assignments(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    technician = await UserFactory.create_user(
        db_session,
        email="scoped.technician@example.com",
    )
    assigned_client = await ClientFactory.create(
        db_session,
        name="Assigned tenant",
        technicians=[technician],
    )
    unassigned_client = await ClientFactory.create(
        db_session,
        name="Unassigned tenant",
    )
    previous_user = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=technician.id,
        email=technician.email,
        permissions={"clients:read"},
    )

    try:
        list_response = await async_client.get("/api/v1/clients")
        assigned_response = await async_client.get(
            f"/api/v1/clients/{assigned_client.id}"
        )
        unassigned_response = await async_client.get(
            f"/api/v1/clients/{unassigned_client.id}"
        )
    finally:
        if previous_user is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous_user

    assert list_response.status_code == 200, list_response.text
    assert {item["id"] for item in list_response.json()} == {
        str(assigned_client.id)
    }
    assert assigned_response.status_code == 200, assigned_response.text
    assert unassigned_response.status_code == 404


@pytest.mark.integration
@pytest.mark.anyio
async def test_admin_client_list_includes_unassigned_clients(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    admin = await UserFactory.create_user(
        db_session,
        email="tenant.admin@example.com",
    )
    client = await ClientFactory.create(db_session, name="Admin-visible tenant")
    previous_user = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=admin.id,
        email=admin.email,
        permissions={"clients:read", "clients:create"},
    )

    try:
        response = await async_client.get("/api/v1/clients")
    finally:
        if previous_user is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous_user

    assert response.status_code == 200, response.text
    assert str(client.id) in {item["id"] for item in response.json()}
