"""
Ciclo eliminar -> volver a registrar un dispositivo (en vivo y offline .conf).

Verifica que la eliminación se confirme realmente (no solo flush), que el nuevo registro
no colisione con restos del anterior y que nunca queden dispositivos duplicados.
"""

import uuid
from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.clients.api import ClientsAPI
from app.core.rbac.context import AuthenticatedUser
from app.devices.dependencies import (
    HardeningConfigAuditor,
    HardeningConfigInspector,
    get_device_prober,
)
from app.devices.exceptions import DeviceAlreadyExistsError, DeviceNotFoundError
from app.devices.models import Device, DevicePartition
from app.devices.schemas import ConnectivityCheckResult, DeviceCreate
from app.devices.service import DeviceService
from app.hardening.api import HardeningAPI
from app.hardening.models import AuditReport
from app.infrastructure.brokers.factory import get_event_publisher
from app.main import app
from tests.devices.test_device_registration import OFFLINE_MULTI_VDOM_CONF, StaticProber
from tests.hardening.services.test_backup_audit_service import (
    OFFLINE_DEVICE_CONF,
    _isolate_system_profiles,
)
from tests.support.factories.client_factory import ClientFactory
from tests.support.factories.user_factory import UserFactory

LIVE_HOST = "192.0.2.210"
LIVE_SERIAL = "FGT-REREGISTER-001"
OFFLINE_MULTI_VDOM_SERIAL = "FGT60FTK2209A001"


def _reachable_prober() -> StaticProber:
    return StaticProber(
        ConnectivityCheckResult(
            is_reachable=True,
            serial_number=LIVE_SERIAL,
            detected_version="v7.2.8",
            vdom_mode="standalone",
        )
    )


def _service(db_session: AsyncSession, prober=None, auditor=None) -> DeviceService:
    return DeviceService(
        db=db_session,
        clients_api=ClientsAPI(db_session),
        prober=prober or AsyncMock(),
        fetcher=AsyncMock(fetch_endpoints_data=AsyncMock(
            return_value={"system/interface": {"results": []}}
        )),
        config_inspector=HardeningConfigInspector(),
        config_auditor=auditor,
        live_auditor=AsyncMock(
            audit_registered_device=AsyncMock(return_value=uuid.uuid4())
        ),
    )


async def _count(db_session: AsyncSession, *criteria) -> int:
    return await db_session.scalar(select(func.count(Device.id)).where(*criteria))


async def _partitions_of(db_session: AsyncSession, device_id: uuid.UUID) -> list[DevicePartition]:
    return list(
        (
            await db_session.scalars(
                select(DevicePartition).where(DevicePartition.device_id == device_id)
            )
        ).all()
    )


async def _assert_delete_was_committed(db_session: AsyncSession, device_id: uuid.UUID) -> None:
    # Descartar el trabajo pendiente demuestra que la eliminación quedó confirmada y no solo en flush.
    await db_session.rollback()
    db_session.expunge_all()
    assert await db_session.get(Device, device_id) is None
    assert await _partitions_of(db_session, device_id) == []


@pytest.mark.integration
@pytest.mark.anyio
async def test_live_device_can_be_deleted_and_registered_again_without_duplicates(
    db_session: AsyncSession,
):
    client = await ClientFactory.create(db_session)
    service = _service(db_session, prober=_reachable_prober())
    payload = DeviceCreate(
        name="FW Reconectado",
        host=LIVE_HOST,
        api_token="long-enough-secret",
        client_id=client.id,
    )

    first = await service.create_device(payload)
    with pytest.raises(DeviceAlreadyExistsError):
        await service.create_device(payload)
    assert await _count(db_session, Device.host == LIVE_HOST) == 1

    await service.delete_device(first.id)
    await _assert_delete_was_committed(db_session, first.id)
    with pytest.raises(DeviceNotFoundError):
        await service.get_by_id_or_fail(first.id)

    second = await _service(db_session, prober=_reachable_prober()).create_device(payload)

    assert second.id != first.id
    assert await _count(db_session, Device.host == LIVE_HOST) == 1
    assert await _count(db_session, Device.serial_number == LIVE_SERIAL) == 1
    partitions = await _partitions_of(db_session, second.id)
    assert [(p.is_root, p.client_id) for p in partitions] == [(True, client.id)]


@pytest.mark.integration
@pytest.mark.anyio
async def test_offline_device_reregistration_is_blocked_until_deleted(
    db_session: AsyncSession,
):
    client = await ClientFactory.create(db_session)
    other_client = await ClientFactory.create(db_session)
    service = _service(db_session)
    same_serial = Device.serial_number == OFFLINE_MULTI_VDOM_SERIAL

    first, _, _ = await service.register_device_from_config(
        file_content=OFFLINE_MULTI_VDOM_CONF, client_id=client.id
    )
    # El serial es el único control: ni otro nombre ni otro cliente evitan el bloqueo.
    for client_id, name in (
        (client.id, None),
        (client.id, "Nombre distinto"),
        (other_client.id, None),
    ):
        with pytest.raises(DeviceAlreadyExistsError):
            await service.register_device_from_config(
                file_content=OFFLINE_MULTI_VDOM_CONF, client_id=client_id, name=name
            )
    assert await _count(db_session, same_serial) == 1

    await service.delete_device(first.id)
    await _assert_delete_was_committed(db_session, first.id)

    second, _, _ = await _service(db_session).register_device_from_config(
        file_content=OFFLINE_MULTI_VDOM_CONF, client_id=client.id
    )

    assert second.id != first.id
    assert second.serial_number == OFFLINE_MULTI_VDOM_SERIAL
    assert await _count(db_session, same_serial) == 1
    partitions = await _partitions_of(db_session, second.id)
    assert sorted(p.name for p in partitions) == ["LEGALES", "root"]
    assert {p.client_id for p in partitions} == {client.id}


@pytest.mark.integration
@pytest.mark.anyio
async def test_reregistered_offline_device_gets_fresh_snapshots_not_previous_ones(
    db_session: AsyncSession,
):
    client = await ClientFactory.create(db_session)
    system_profiles, _ = await _isolate_system_profiles(db_session)

    first, _, first_audits = await _service(
        db_session, auditor=HardeningConfigAuditor(db_session)
    ).register_device_from_config(file_content=OFFLINE_DEVICE_CONF, client_id=client.id)
    old_report_ids = {audit.report_id for audit in first_audits}
    assert len(old_report_ids) == len(system_profiles)

    await _service(db_session).delete_device(first.id)
    await _assert_delete_was_committed(db_session, first.id)

    # El histórico se conserva, pero desvinculado del equipo eliminado.
    old_reports = (
        await db_session.scalars(select(AuditReport).where(AuditReport.id.in_(old_report_ids)))
    ).all()
    assert {r.device_id for r in old_reports} == {None}
    assert {r.partition_id for r in old_reports} == {None}

    second, _, second_audits = await _service(
        db_session, auditor=HardeningConfigAuditor(db_session)
    ).register_device_from_config(file_content=OFFLINE_DEVICE_CONF, client_id=client.id)
    new_report_ids = {audit.report_id for audit in second_audits}

    assert second.id != first.id
    assert len(new_report_ids) == len(system_profiles)
    assert not new_report_ids & old_report_ids
    device_reports = (
        await db_session.scalars(select(AuditReport.id).where(AuditReport.device_id == second.id))
    ).all()
    assert set(device_reports) == new_report_ids
    latest = await HardeningAPI(db_session).get_latest_snapshot(second.id)
    assert latest is not None and latest.id in new_report_ids


@pytest.mark.integration
@pytest.mark.anyio
async def test_endpoints_delete_and_reregister_offline_device_without_duplicates(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    client = await ClientFactory.create(db_session)
    await _isolate_system_profiles(db_session)
    user = await UserFactory.create_user(db_session)
    overrides = {
        get_current_user: lambda: AuthenticatedUser(
            id=user.id,
            email="reregister-admin@example.com",
            is_superuser=True,
            permissions={"devices:create", "devices:read", "devices:delete"},
        ),
        get_event_publisher: lambda: AsyncMock(),
        get_device_prober: lambda: AsyncMock(),
    }
    previous = {key: app.dependency_overrides.get(key) for key in overrides}
    app.dependency_overrides.update(overrides)

    async def upload():
        return await async_client.post(
            "/api/v1/devices/from-config",
            data={"client_id": str(client.id), "name": "FW Reconexion"},
            files={"file": ("backup.conf", OFFLINE_DEVICE_CONF, "text/plain")},
        )

    try:
        created = await upload()
        duplicated = await upload()
        first_id = created.json()["id"]
        deleted = await async_client.delete(f"/api/v1/devices/{first_id}")
        gone = await async_client.get(f"/api/v1/devices/{first_id}")
        recreated = await upload()
        duplicated_again = await upload()
    finally:
        for key, value in previous.items():
            if value is None:
                app.dependency_overrides.pop(key, None)
            else:
                app.dependency_overrides[key] = value

    assert created.status_code == 201, created.text
    assert duplicated.status_code == 409
    assert duplicated.json()["error"]["code"] == "DEVICE_ALREADY_EXISTS"
    assert deleted.status_code == 204
    assert gone.status_code == 404
    assert recreated.status_code == 201, recreated.text
    assert recreated.json()["id"] != first_id
    assert duplicated_again.status_code == 409
    assert await _count(db_session, Device.name == "FW Reconexion") == 1
    assert recreated.json()["serial_number"] == created.json()["serial_number"]
    assert await _count(db_session, Device.serial_number == created.json()["serial_number"]) == 1
    assert len(recreated.json()["initial_audits"]) == len(created.json()["initial_audits"])
