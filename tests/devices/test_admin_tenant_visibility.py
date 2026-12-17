import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.core.rbac.context import AuthenticatedUser
from app.main import app
from tests.support.factories.device_factory import DeviceFactory
from tests.support.factories.user_factory import UserFactory


@pytest.mark.integration
@pytest.mark.anyio
async def test_admin_can_list_and_open_devices_without_tenant_assignment(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    admin = await UserFactory.create_user(
        db_session,
        email="device.admin@example.com",
    )
    device = await DeviceFactory.create(db_session, name="Unassigned firewall")
    previous_user = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=admin.id,
        email=admin.email,
        permissions={"devices:read", "devices:create"},
    )

    try:
        list_response = await async_client.get("/api/v1/devices")
        detail_response = await async_client.get(
            f"/api/v1/devices/{device.id}"
        )
    finally:
        if previous_user is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous_user

    assert list_response.status_code == 200, list_response.text
    assert str(device.id) in {item["id"] for item in list_response.json()}
    assert detail_response.status_code == 200, detail_response.text
