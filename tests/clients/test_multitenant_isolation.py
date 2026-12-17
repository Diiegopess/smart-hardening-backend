import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.core.rbac.context import AuthenticatedUser
from app.devices.models import DevicePartition, PartitionKind
from app.main import app
from tests.support.factories.client_factory import ClientFactory
from tests.support.factories.device_factory import DeviceFactory
from tests.support.factories.hardening_factory import HardeningFactory
from tests.support.factories.user_factory import UserFactory


@pytest.mark.integration
@pytest.mark.anyio
async def test_technician_cannot_access_other_tenant_device_or_audit(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    technician = await UserFactory.create_user(
        db_session,
        email="tenant-a-technician@example.com",
    )
    tenant_a = await ClientFactory.create(
        db_session,
        name="Tenant A",
        technicians=[technician],
    )
    tenant_b = await ClientFactory.create(db_session, name="Tenant B")
    device_a = await DeviceFactory.create(db_session, name="Tenant A firewall")
    device_b = await DeviceFactory.create(db_session, name="Tenant B firewall")
    db_session.add_all(
        [
            DevicePartition(
                device_id=device_a.id,
                client_id=tenant_a.id,
                name="root",
                kind=PartitionKind.VDOM,
                is_root=True,
                is_active=True,
            ),
            DevicePartition(
                device_id=device_b.id,
                client_id=tenant_b.id,
                name="root",
                kind=PartitionKind.VDOM,
                is_root=True,
                is_active=True,
            ),
        ]
    )
    report = await HardeningFactory.create_report(
        db_session,
        device_id=device_b.id,
    )

    previous_user = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=technician.id,
        email=technician.email,
        permissions={
            "devices:read",
            "vdoms:read",
            "hardening:read",
        },
    )
    try:
        device_response = await async_client.get(
            f"/api/v1/devices/{device_b.id}"
        )
        audit_response = await async_client.get(
            f"/api/v1/hardening/reports/{report.id}"
        )
        list_response = await async_client.get("/api/v1/devices")
    finally:
        if previous_user is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous_user

    assert device_response.status_code in {403, 404}
    assert audit_response.status_code in {403, 404}
    assert list_response.status_code == 200
    listed_ids = {item["id"] for item in list_response.json()}
    assert str(device_a.id) in listed_ids
    assert str(device_b.id) not in listed_ids
