import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.hardening.api import HardeningAPI
from app.hardening.models import ProfileType
from app.hardening.repository import HardeningRepository
from app.hardening.schemas import AuditReportResponse
from app.hardening.service import HardeningService
from app.hardening.services.backup_audit_service import BackupAuditService
from app.hardening.services.live_audit_service import LiveAuditService
from app.hardening.services.report_query_service import ReportQueryService
from app.infrastructure.integrations.base import BaseConfigFetcher
from tests.support.factories.device_factory import DeviceFactory
from tests.support.factories.hardening_factory import HardeningFactory
from tests.support.factories.vdom_factory import VDOMFactory

pytestmark = [pytest.mark.integration, pytest.mark.anyio]

BASE_TIME = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


async def test_latest_system_snapshots_are_independent_and_exclude_partition_reports(db_session):
    profiles = [
        await HardeningFactory.create_profile(
            db_session, profile_type=ProfileType.SYSTEM, standard=standard
        )
        for standard in ("CIS", "FORTINET_BP")
    ]
    missing = await HardeningFactory.create_profile(db_session, profile_type=ProfileType.SYSTEM)
    disabled = await HardeningFactory.create_profile(
        db_session, profile_type=ProfileType.SYSTEM, is_enabled=False
    )
    custom = await HardeningFactory.create_profile(db_session)
    device = await DeviceFactory.create(db_session)
    other = await DeviceFactory.create(db_session)
    partition = await VDOMFactory.create(db_session, device_id=device.id)
    expected = []
    for index, profile in enumerate(profiles):
        await HardeningFactory.create_report(
            db_session, device_id=device.id, profile_id=profile.id, executed_at=BASE_TIME
        )
        expected.append(await HardeningFactory.create_report(
            db_session, device_id=device.id, profile_id=profile.id,
            executed_at=BASE_TIME + timedelta(days=index + 1), score=40 + index * 20
        ))
        await HardeningFactory.create_report(
            db_session, device_id=other.id, profile_id=profile.id,
            executed_at=BASE_TIME + timedelta(days=10)
        )
        await HardeningFactory.create_report(
            db_session, device_id=device.id, profile_id=profile.id,
            partition_id=partition.id, executed_at=BASE_TIME + timedelta(days=20)
        )

    results = await ReportQueryService(HardeningRepository(db_session)).get_system_profile_snapshots(device.id)
    by_profile = {item.profile_id: item for item in results}
    assert [by_profile[p.id].snapshot.id for p in profiles] == [r.id for r in expected]
    assert by_profile[missing.id].snapshot is None
    assert disabled.id not in by_profile
    assert custom.id not in by_profile


@pytest.fixture
def isolated_service(db_session: AsyncSession) -> HardeningService:
    """HardeningService con todos los motores de ejecución y el fetcher espiados."""
    service = HardeningService(
        repository=HardeningRepository(session=db_session),
        fetcher=Mock(spec=BaseConfigFetcher),
    )
    service.live_service = Mock(spec=LiveAuditService)
    service.backup_service = Mock(spec=BackupAuditService)
    return service


def _assert_no_execution_engine_calls(service: HardeningService) -> None:
    assert service.fetcher.mock_calls == []
    assert service.live_service.mock_calls == []
    assert service.backup_service.mock_calls == []


async def test_get_latest_snapshot_returns_most_recent_report(
    db_session: AsyncSession, isolated_service: HardeningService
):
    device = await DeviceFactory.create(db_session)
    # El orden de inserción no coincide con el cronológico a propósito.
    oldest = await HardeningFactory.create_report(
        db_session, device_id=device.id, executed_at=BASE_TIME, score=10.0
    )
    newest = await HardeningFactory.create_report(
        db_session,
        device_id=device.id,
        executed_at=BASE_TIME + timedelta(days=2),
        score=90.0,
    )
    middle = await HardeningFactory.create_report(
        db_session,
        device_id=device.id,
        executed_at=BASE_TIME + timedelta(days=1),
        score=50.0,
    )
    await HardeningFactory.create_finding(db_session, report=newest)
    # Reporte de otro dispositivo más reciente: no debe filtrarse.
    other_device = await DeviceFactory.create(db_session)
    await HardeningFactory.create_report(
        db_session,
        device_id=other_device.id,
        executed_at=BASE_TIME + timedelta(days=10),
    )

    query_service: ReportQueryService = isolated_service.query_service
    snapshot = await query_service.get_latest_device_snapshot(device.id)

    assert isinstance(snapshot, AuditReportResponse)
    assert snapshot.id == newest.id
    assert snapshot.id not in {oldest.id, middle.id}
    assert snapshot.device_id == device.id
    assert snapshot.executed_at == BASE_TIME + timedelta(days=2)
    assert snapshot.score == 90.0
    assert len(snapshot.findings) == 1
    _assert_no_execution_engine_calls(isolated_service)


async def test_get_latest_snapshot_ignores_newer_partition_reports(
    db_session: AsyncSession, isolated_service: HardeningService
):
    device = await DeviceFactory.create(db_session)
    partition = await VDOMFactory.create(db_session, device_id=device.id)
    device_report = await HardeningFactory.create_report(
        db_session, device_id=device.id, executed_at=BASE_TIME
    )
    await HardeningFactory.create_report(
        db_session,
        device_id=device.id,
        partition_id=partition.id,
        executed_at=BASE_TIME + timedelta(days=1),
    )

    snapshot = await isolated_service.query_service.get_latest_device_snapshot(
        device.id
    )

    assert snapshot is not None
    assert snapshot.id == device_report.id
    assert snapshot.partition_id is None
    _assert_no_execution_engine_calls(isolated_service)


async def test_get_latest_snapshot_returns_none_when_no_reports_exist(
    db_session: AsyncSession, isolated_service: HardeningService
):
    device = await DeviceFactory.create(db_session)

    snapshot = await isolated_service.query_service.get_latest_device_snapshot(
        device.id
    )

    assert snapshot is None
    _assert_no_execution_engine_calls(isolated_service)


async def test_get_latest_snapshot_returns_none_for_unknown_device(
    isolated_service: HardeningService,
):
    snapshot = await isolated_service.query_service.get_latest_device_snapshot(
        uuid.uuid4()
    )

    assert snapshot is None
    _assert_no_execution_engine_calls(isolated_service)


async def test_facade_get_latest_snapshot_never_invokes_execution_engines(
    db_session: AsyncSession, isolated_service: HardeningService
):
    device = await DeviceFactory.create(db_session)
    empty_device = await DeviceFactory.create(db_session)
    report = await HardeningFactory.create_report(
        db_session, device_id=device.id, executed_at=BASE_TIME
    )
    hardening_api = HardeningAPI(session=db_session, service=isolated_service)

    snapshot = await hardening_api.get_latest_snapshot(device.id)
    missing = await hardening_api.get_latest_snapshot(empty_device.id)

    assert snapshot is not None
    assert snapshot.id == report.id
    assert missing is None
    _assert_no_execution_engine_calls(isolated_service)


async def test_master_report_is_listed_by_partition_and_respects_tenant_scope(
    db_session: AsyncSession, isolated_service: HardeningService
):
    device = await DeviceFactory.create(db_session)
    root = await VDOMFactory.create(db_session, device_id=device.id)
    other = await VDOMFactory.create(db_session, device_id=device.id)
    master = await HardeningFactory.create_report(
        db_session, device_id=device.id, executed_at=BASE_TIME
    )
    await HardeningFactory.create_finding(db_session, report=master)
    for partition in (root, other):
        await HardeningFactory.create_finding(
            db_session,
            report=master,
            partition_id=partition.id,
            partition_name=partition.name,
        )
    service = isolated_service.query_service

    by_partition = await service.list_reports(partition_id=other.id)
    fully_authorized = await service.list_reports(
        device_id=device.id, allowed_partition_ids=[root.id, other.id]
    )
    partially_authorized = await service.list_reports(
        device_id=device.id, allowed_partition_ids=[root.id]
    )

    assert [report["id"] for report in by_partition] == [master.id]
    assert [report["id"] for report in fully_authorized] == [master.id]
    # No se exponen hallazgos de particiones de otros tenants.
    assert partially_authorized == []
    _assert_no_execution_engine_calls(isolated_service)
