

import uuid
from unittest.mock import AsyncMock, patch
import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.core.rbac.context import AuthenticatedUser
from app.devices.models import FortigateDevice
from app.devices.dependencies import get_live_device_auditor
from app.devices.dependencies import get_device_fetcher
from app.devices.schemas import ConnectivityCheckResult
from app.infrastructure.brokers.factory import get_event_publisher
from app.main import app
from tests.support.factories.device_factory import DeviceFactory


@pytest.fixture(autouse=True)
def override_test_dependencies():
    """Aísla la autenticación y la publicación de eventos en estas pruebas."""
    mock_user = AuthenticatedUser(
        id=uuid.uuid4(),
        email="admin.test@example.com",
        is_superuser=True,
    )

    async def _mock_get_current_user():
        return mock_user

    app.dependency_overrides[get_current_user] = _mock_get_current_user
    app.dependency_overrides[get_event_publisher] = lambda: AsyncMock()
    app.dependency_overrides[get_device_fetcher] = lambda: AsyncMock(
        fetch_endpoints_data=AsyncMock(return_value={
            "system/interface": {"results": []},
            "cmdb/system/vdom": {"results": [{"name": "root"}]},
        })
    )
    yield
    app.dependency_overrides.pop(get_current_user, None)
    app.dependency_overrides.pop(get_event_publisher, None)
    app.dependency_overrides.pop(get_device_fetcher, None)


@pytest.mark.anyio
async def test_get_supported_versions(async_client: AsyncClient):
    response = await async_client.get("/api/v1/devices/supported-versions")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert any(v["value"] == "7.2" for v in data)


@pytest.mark.anyio
async def test_create_device_persists_in_real_test_db(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    previous_live_auditor = app.dependency_overrides.get(get_live_device_auditor)
    live_auditor = AsyncMock(
        audit_registered_device=AsyncMock(return_value=uuid.uuid4())
    )
    app.dependency_overrides[get_live_device_auditor] = lambda: live_auditor
    payload = {
        "name": "FW-TEST-INTEGRATION",
        "host": "10.200.0.50",
        "port": 443,
        "api_token": "token_prueba_integracion_123",
        "fortios_version": "7.2",
        "has_vdom_enabled": True,
    }

    try:
        with patch(
            "app.infrastructure.integrations.fortinet.prober.FortinetProber.probe",
            new_callable=AsyncMock,
        ) as mock_probe:
            mock_probe.return_value = ConnectivityCheckResult(
                is_reachable=True,
                serial_number="FG200ETESTSERIAL",
                vdom_mode="multi-vdom",
            )

            response = await async_client.post("/api/v1/devices", json=payload)
    finally:
        if previous_live_auditor is None:
            app.dependency_overrides.pop(get_live_device_auditor, None)
        else:
            app.dependency_overrides[get_live_device_auditor] = previous_live_auditor

    assert response.status_code == 201
    res_data = response.json()
    assert res_data["name"] == payload["name"]
    assert res_data["serial_number"] == "FG200ETESTSERIAL"
    assert res_data["has_vdom_enabled"] is True

    device_id = uuid.UUID(res_data["id"])
    stmt = select(FortigateDevice).where(FortigateDevice.id == device_id)
    exec_res = await db_session.execute(stmt)
    persisted = exec_res.scalar_one_or_none()

    assert persisted is not None
    assert persisted.host == "10.200.0.50"
    assert persisted.encrypted_api_token != payload["api_token"]
    live_auditor.audit_registered_device.assert_awaited_once()
    audit_args = live_auditor.audit_registered_device.await_args
    assert audit_args.args[0] == device_id
    assert isinstance(audit_args.kwargs["executed_by"], uuid.UUID)


@pytest.mark.anyio
async def test_list_devices_returns_persisted_records(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    device1 = await DeviceFactory.create(db=db_session, name="FW-LIST-1")
    device2 = await DeviceFactory.create(db=db_session, name="FW-LIST-2")

    response = await async_client.get("/api/v1/devices")

    assert response.status_code == 200
    items = response.json()
    device_ids = [item["id"] for item in items]

    assert str(device1.id) in device_ids
    assert str(device2.id) in device_ids


@pytest.mark.anyio
async def test_delete_device_removes_from_db(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    device = await DeviceFactory.create(db=db_session, name="FW-TO-DELETE")

    response = await async_client.delete(f"/api/v1/devices/{device.id}")
    assert response.status_code == 204

    stmt = select(FortigateDevice).where(FortigateDevice.id == device.id)
    res = await db_session.execute(stmt)
    assert res.scalar_one_or_none() is None