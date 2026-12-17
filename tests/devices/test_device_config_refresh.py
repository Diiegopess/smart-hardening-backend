"""Registro híbrido por serial y actualización ("Actualizar") de dispositivos offline (.conf)."""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.clients.api import ClientsAPI
from app.core.events.base import EventMetadata
from app.core.exceptions import AppException
from app.core.rbac.context import AuthenticatedUser
from app.devices.dependencies import HardeningConfigAuditor, HardeningConfigInspector
from app.devices.exceptions import (
    ConfigDeviceMismatchError,
    DeviceAlreadyExistsError,
    LiveDeviceConfigRefreshError,
)
from app.devices.models import Device, DeviceInterface, DevicePartition
from app.devices.service import DeviceService
from app.hardening.api import HardeningAPI
from app.hardening.exceptions import InvalidExecutionPayloadException
from app.hardening.models import AuditReport
from app.infrastructure.brokers.factory import get_event_publisher
from app.main import app
from tests.devices.test_device_registration import OFFLINE_MULTI_VDOM_CONF
from tests.hardening.services.test_backup_audit_service import _isolate_system_profiles
from tests.support.factories.client_factory import ClientFactory
from tests.support.factories.device_factory import DeviceFactory
from tests.support.factories.user_factory import UserFactory

SERIAL = "FGT60FTK2209A001"
REFRESHED_CONF = OFFLINE_MULTI_VDOM_CONF.replace("7.2.8", "7.4.3").replace("LEGALES", "FINANZAS")
SERIALLESS_CONF = OFFLINE_MULTI_VDOM_CONF.replace(f'        set alias "{SERIAL}"\n', "")
FOREIGN_CONF = OFFLINE_MULTI_VDOM_CONF.replace(SERIAL, "FGT60FTK2209A999")


def _service(db_session: AsyncSession, auditor=None, publisher=None) -> DeviceService:
    return DeviceService(
        db=db_session,
        clients_api=ClientsAPI(db_session),
        prober=AsyncMock(),
        publisher=publisher,
        config_inspector=HardeningConfigInspector(),
        config_auditor=auditor or HardeningConfigAuditor(db_session),
    )


async def _registered_device(db_session: AsyncSession, file_content: str = OFFLINE_MULTI_VDOM_CONF):
    client = await ClientFactory.create(db_session)
    system_profiles, _ = await _isolate_system_profiles(db_session)
    user = await UserFactory.create_user(db_session)
    device, _, initial_audits = await _service(db_session).register_device_from_config(
        file_content=file_content,
        client_id=client.id,
        executed_by=user.id,
        serial_number=None if SERIAL in file_content else "FGT60FTK2209C001",
    )
    return client, system_profiles, user, device, initial_audits


async def _partitions(db_session: AsyncSession, device_id: uuid.UUID) -> dict[str, DevicePartition]:
    rows = (
        await db_session.scalars(
            select(DevicePartition)
            .where(DevicePartition.device_id == device_id)
            .execution_options(populate_existing=True)
        )
    ).all()
    return {p.name: p for p in rows}


async def _report_count(db_session: AsyncSession, device_id: uuid.UUID) -> int:
    return await db_session.scalar(
        select(func.count(AuditReport.id)).where(AuditReport.device_id == device_id)
    )


@pytest.mark.integration
@pytest.mark.anyio
async def test_inspect_config_reports_detected_serial_and_registration_state(
    db_session: AsyncSession,
):
    service = _service(db_session)

    detected = await service.inspect_config_file(OFFLINE_MULTI_VDOM_CONF)
    missing = await service.inspect_config_file(SERIALLESS_CONF, "backup.conf")
    await _registered_device(db_session)
    registered = await service.inspect_config_file(OFFLINE_MULTI_VDOM_CONF)

    assert detected.serial_detected is True and detected.serial_number == SERIAL
    assert detected.already_registered is False
    assert detected.firmware_version.startswith("7.2.8")
    assert sorted(detected.partition_names) == ["LEGALES", "root"]
    assert missing.serial_detected is False and missing.serial_number is None
    assert registered.already_registered is True


@pytest.mark.integration
@pytest.mark.anyio
async def test_register_with_existing_serial_points_user_to_refresh(db_session: AsyncSession):
    client, *_ = await _registered_device(db_session)

    with pytest.raises(DeviceAlreadyExistsError, match="Actualizar"):
        await _service(db_session).register_device_from_config(
            file_content=REFRESHED_CONF, client_id=client.id
        )


@pytest.mark.integration
@pytest.mark.anyio
async def test_refresh_syncs_version_and_vdoms_and_takes_new_snapshot(db_session: AsyncSession):
    client, system_profiles, user, device, initial_audits = await _registered_device(db_session)
    # now() es constante en la transaccion externa del fixture; separar las dos ejecuciones.
    await db_session.execute(
        update(AuditReport)
        .where(AuditReport.id.in_([audit.report_id for audit in initial_audits]))
        .values(executed_at=datetime.now(timezone.utc) - timedelta(days=1))
    )
    publisher = AsyncMock()
    metadata = EventMetadata()
    devices_before = await db_session.scalar(select(func.count(Device.id)))

    result = await _service(db_session, publisher=publisher).refresh_device_from_config(
        device_id=device.id,
        file_content=REFRESHED_CONF,
        executed_by=user.id,
        metadata=metadata,
    )

    partitions = await _partitions(db_session, device.id)
    assert await db_session.scalar(select(func.count(Device.id))) == devices_before
    assert result.previous_version == "7.2.8"
    assert result.device.os_version == "7.4.3"
    assert result.device.serial_number == SERIAL
    assert result.added_partitions == ["FINANZAS"]
    assert result.deactivated_partitions == ["LEGALES"]
    assert partitions["LEGALES"].is_active is False
    assert partitions["FINANZAS"].is_active is True
    assert partitions["FINANZAS"].client_id == client.id
    assert partitions["root"].is_root is True
    assert {a.profile_id for a in result.audits} == {p.id for p in system_profiles}
    assert not {a.report_id for a in result.audits} & {a.report_id for a in initial_audits}
    assert await _report_count(db_session, device.id) == 2 * len(system_profiles)

    report = await db_session.get(AuditReport, result.audits[0].report_id)
    assert report.firmware_version_evaluated == "7.4.3"
    latest = await HardeningAPI(db_session).get_latest_snapshot(device.id)
    assert latest is not None and latest.id in {a.report_id for a in result.audits}
    event = publisher.publish.await_args.kwargs["event"]
    assert event.event_type == "device.config_refreshed"
    assert event.payload["deactivated_partitions"] == ["LEGALES"]


@pytest.mark.integration
@pytest.mark.anyio
async def test_refresh_reactivates_partition_that_comes_back(db_session: AsyncSession):
    _, _, user, device, _ = await _registered_device(db_session)
    service = _service(db_session)
    await service.refresh_device_from_config(
        device_id=device.id, file_content=REFRESHED_CONF, executed_by=user.id
    )

    result = await service.refresh_device_from_config(
        device_id=device.id, file_content=OFFLINE_MULTI_VDOM_CONF, executed_by=user.id
    )

    partitions = await _partitions(db_session, device.id)
    assert result.added_partitions == ["LEGALES"]
    assert result.deactivated_partitions == ["FINANZAS"]
    assert partitions["LEGALES"].is_active is True
    assert len(partitions) == 3


@pytest.mark.integration
@pytest.mark.anyio
async def test_refresh_rejects_backup_from_another_device(db_session: AsyncSession):
    _, _, user, device, _ = await _registered_device(db_session)
    service = _service(db_session)
    reports_before = await _report_count(db_session, device.id)

    with pytest.raises(ConfigDeviceMismatchError) as file_exc:
        await service.refresh_device_from_config(
            device_id=device.id, file_content=FOREIGN_CONF, executed_by=user.id
        )
    with pytest.raises(ConfigDeviceMismatchError):
        await service.refresh_device_from_config(
            device_id=device.id,
            file_content=SERIALLESS_CONF,
            serial_number="FGT60FTK2209A999",
            executed_by=user.id,
        )

    assert file_exc.value.status_code == 409
    assert file_exc.value.error_code == "CONFIG_DEVICE_MISMATCH"
    assert await _report_count(db_session, device.id) == reports_before


@pytest.mark.integration
@pytest.mark.anyio
async def test_refresh_accepts_serialless_backup_for_device_with_serial(db_session: AsyncSession):
    _, _, user, device, _ = await _registered_device(db_session)

    result = await _service(db_session).refresh_device_from_config(
        device_id=device.id, file_content=SERIALLESS_CONF, executed_by=user.id
    )

    assert result.device.serial_number == SERIAL
    assert result.audits


@pytest.mark.integration
@pytest.mark.anyio
async def test_refresh_legacy_device_without_serial_requires_and_assigns_one(
    db_session: AsyncSession,
):
    _, _, user, device, _ = await _registered_device(db_session, SERIALLESS_CONF)
    device.serial_number = None
    await db_session.commit()
    other_serial = "FGT60FTK2209D001"
    await DeviceFactory.create(db_session, serial_number=other_serial)
    service = _service(db_session)

    with pytest.raises(AppException, match="número de serie"):
        await service.refresh_device_from_config(
            device_id=device.id, file_content=SERIALLESS_CONF, executed_by=user.id
        )
    with pytest.raises(DeviceAlreadyExistsError):
        await service.refresh_device_from_config(
            device_id=device.id,
            file_content=SERIALLESS_CONF,
            serial_number=other_serial,
            executed_by=user.id,
        )
    result = await service.refresh_device_from_config(
        device_id=device.id,
        file_content=SERIALLESS_CONF,
        serial_number="fgt60ftk2209e001",
        executed_by=user.id,
    )

    assert result.device.serial_number == "FGT60FTK2209E001"


@pytest.mark.integration
@pytest.mark.anyio
async def test_refresh_rejects_live_device(db_session: AsyncSession):
    live = await DeviceFactory.create(db_session)

    with pytest.raises(LiveDeviceConfigRefreshError):
        await _service(db_session).refresh_device_from_config(
            device_id=live.id, file_content=OFFLINE_MULTI_VDOM_CONF
        )


@pytest.mark.integration
@pytest.mark.anyio
async def test_refresh_is_atomic_when_snapshot_fails(db_session: AsyncSession):
    _, _, user, device, _ = await _registered_device(db_session)
    device_id = device.id
    reports_before = await _report_count(db_session, device_id)
    real_auditor = HardeningConfigAuditor(db_session)

    class FailingAfterAuditAuditor:
        async def audit_registered_config(self, **kwargs):
            await real_auditor.audit_registered_config(**kwargs)
            raise InvalidExecutionPayloadException("Fallo simulado tras auditar")

    with pytest.raises(InvalidExecutionPayloadException):
        await _service(db_session, FailingAfterAuditAuditor()).refresh_device_from_config(
            device_id=device_id, file_content=REFRESHED_CONF, executed_by=user.id
        )

    saved_version = await db_session.scalar(select(Device.os_version).where(Device.id == device_id))
    partitions = await _partitions(db_session, device_id)
    assert saved_version == "7.2.8"
    assert sorted(partitions) == ["LEGALES", "root"]
    assert all(p.is_active for p in partitions.values())
    assert await _report_count(db_session, device_id) == reports_before


@pytest.mark.integration
@pytest.mark.anyio
@pytest.mark.parametrize("fail_audit", [False, True])
async def test_refresh_replaces_inventory_atomically_and_preserves_unchanged_ids(db_session, fail_audit):
    original = OFFLINE_MULTI_VDOM_CONF.replace(
        "set allowaccess", "set type physical\n            set allowaccess"
    )
    _, _, user, device, _ = await _registered_device(db_session, original)
    device_id = device.id
    before = dict((await db_session.execute(
        select(DeviceInterface.name, DeviceInterface.id).where(DeviceInterface.device_id == device_id)
    )).all())
    auditor = AsyncMock()
    auditor.audit_registered_config.return_value = []
    if fail_audit:
        auditor.audit_registered_config.side_effect = InvalidExecutionPayloadException("snapshot failed")
    refreshed = original.replace("LEGALES", "FINANZAS").replace("legal-port", "finance-port")
    service = _service(db_session, auditor=auditor)
    if fail_audit:
        with pytest.raises(InvalidExecutionPayloadException):
            await service.refresh_device_from_config(
                device_id=device_id, file_content=refreshed, executed_by=user.id,
            )
    else:
        await service.refresh_device_from_config(
            device_id=device_id, file_content=refreshed, executed_by=user.id,
        )
    after = dict((await db_session.execute(
        select(DeviceInterface.name, DeviceInterface.id).where(DeviceInterface.device_id == device_id)
    )).all())
    assert after["root-port"] == before["root-port"]
    if fail_audit:
        assert after == before
    else:
        assert set(after) == {"root-port", "finance-port"}
        owner = await db_session.scalar(
            select(DevicePartition.name).join(
                DeviceInterface, DeviceInterface.partition_id == DevicePartition.id,
            ).where(DeviceInterface.device_id == device_id, DeviceInterface.name == "finance-port")
        )
        assert owner == "FINANZAS"


@pytest.mark.integration
@pytest.mark.anyio
async def test_inspect_and_refresh_endpoints(async_client: AsyncClient, db_session: AsyncSession):
    _, system_profiles, user, device, _ = await _registered_device(db_session)
    previous_user = app.dependency_overrides.get(get_current_user)
    previous_publisher = app.dependency_overrides.get(get_event_publisher)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=user.id,
        email="offline-refresh@example.com",
        is_superuser=True,
        permissions={"devices:create", "devices:update"},
    )
    app.dependency_overrides[get_event_publisher] = lambda: AsyncMock()
    refreshed_content = REFRESHED_CONF.replace(
        "set allowaccess", "set type physical\n            set allowaccess"
    )
    try:
        inspected = await async_client.post(
            "/api/v1/devices/from-config/inspect",
            files={"file": ("backup.conf", SERIALLESS_CONF, "text/plain")},
        )
        mismatch = await async_client.post(
            f"/api/v1/devices/{device.id}/refresh-config",
            files={"file": ("backup.conf", FOREIGN_CONF, "text/plain")},
        )
        refreshed = await async_client.post(
            f"/api/v1/devices/{device.id}/refresh-config",
            files={"file": ("backup.conf", refreshed_content, "text/plain")},
        )
    finally:
        for dependency, previous in (
            (get_current_user, previous_user),
            (get_event_publisher, previous_publisher),
        ):
            if previous is None:
                app.dependency_overrides.pop(dependency, None)
            else:
                app.dependency_overrides[dependency] = previous

    assert inspected.status_code == 200, inspected.text
    assert inspected.json()["serial_detected"] is False
    assert inspected.json()["already_registered"] is False
    assert mismatch.status_code == 409
    assert mismatch.json()["error"]["code"] == "CONFIG_DEVICE_MISMATCH"
    assert refreshed.status_code == 200, refreshed.text
    body = refreshed.json()
    assert body["previous_fortios_version"] == "7.2.8"
    assert body["fortios_version"] == "7.4.3"
    assert sorted(body["detected_partitions"]) == ["FINANZAS", "root"]
    assert body["added_partitions"] == ["FINANZAS"]
    assert body["deactivated_partitions"] == ["LEGALES"]
    assert len(body["initial_audits"]) == len(system_profiles)
    assert {interface["name"] for interface in body["interfaces"]} == {"root-port", "legal-port"}
    assert all(interface["partition_id"] for interface in body["interfaces"])
