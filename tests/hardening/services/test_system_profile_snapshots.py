from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch
from uuid import uuid4

import pytest
from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy.dialects import postgresql

from app.hardening.api import HardeningAPI
from app.hardening.exceptions import InvalidExecutionPayloadException
from app.hardening.models import ExecutionType, ProfileType
from app.hardening.repository import HardeningRepository
from app.hardening.dependencies import get_hardening_api, validate_device_read_access
from app.hardening.router import router
from app.hardening.schemas import SystemProfileSnapshotResponse
from app.hardening.service import HardeningService
from app.hardening.services.report_query_service import ReportQueryService
from tests.support.factories.hardening_factory import HardeningFactory

pytestmark = [pytest.mark.unit, pytest.mark.asyncio]


def system_profiles():
    return [
        HardeningFactory.build_profile(name="JSON CIS", standard="CIS", profile_type=ProfileType.SYSTEM),
        HardeningFactory.build_profile(name="JSON Fortinet BP", standard="FORTINET_BP", profile_type=ProfileType.SYSTEM),
    ]


async def test_live_registration_saves_every_system_profile_without_committing():
    profiles = system_profiles()
    report_ids = [uuid4(), uuid4()]
    service = HardeningService(
        SimpleNamespace(list_enabled_system_profiles=AsyncMock(return_value=profiles))
    )
    service.execute_full_device_audit = AsyncMock(
        side_effect=[{"id": report_id, "overall_score": 75} for report_id in report_ids]
    )
    connection = SimpleNamespace(
        host="192.0.2.1", port=443, decrypted_token="test-token",
        fortios_version="7.4.3", serial_number="FGT123",
        has_vdom_enabled=True, has_disk=False, max_vdoms=10,
        has_dedicated_mgmt=False, hardware_model="FGT60F",
        api_capabilities={}, interfaces=[],
    )
    partition = SimpleNamespace(id=uuid4(), name="root")
    devices_api = SimpleNamespace(
        get_connection_data=AsyncMock(return_value=connection),
        get_device_partitions=AsyncMock(return_value=[partition]),
    )
    session = AsyncMock()
    device_id, user_id = uuid4(), uuid4()
    with patch("app.hardening.api.DevicesAPI", return_value=devices_api):
        result = await HardeningAPI(session, service=service).audit_registered_device(
            device_id, executed_by=user_id
        )

    assert result == report_ids[-1]
    calls = service.execute_full_device_audit.await_args_list
    assert [call.kwargs["profile_id"] for call in calls] == [p.id for p in profiles]
    assert [call.kwargs["standard"] for call in calls] == ["CIS", "FORTINET_BP"]
    assert all(call.kwargs["commit"] is False for call in calls)
    assert all(call.kwargs["partition_targets"] == [(partition.id, "root")] for call in calls)
    assert all(call.kwargs["executed_by"] == user_id for call in calls)
    session.commit.assert_not_called()

    service.execute_full_device_audit.reset_mock()
    service.execute_full_device_audit.side_effect = [
        {"id": report_ids[0], "overall_score": 75}, RuntimeError("BP failed")
    ]
    with patch("app.hardening.api.DevicesAPI", return_value=devices_api):
        with pytest.raises(RuntimeError, match="BP failed"):
            await HardeningAPI(session, service=service).audit_registered_device(device_id)
    session.commit.assert_not_called()


async def test_backup_registration_returns_one_snapshot_per_profile():
    profiles = system_profiles()
    repository = SimpleNamespace(list_enabled_system_profiles=AsyncMock(return_value=profiles))
    service = HardeningService(repository)
    report_ids = [uuid4(), uuid4()]
    service.backup_service = SimpleNamespace(
        audit_device_backup=AsyncMock(side_effect=[
            {"id": report_id, "overall_score": score}
            for report_id, score in zip(report_ids, (75, 42.5))
        ])
    )
    results = await service.execute_system_profiles_backup_audit(
        "config system global\nend", uuid4(), [], False
    )
    assert [item["report_id"] for item in results] == report_ids
    assert [item["profile_id"] for item in results] == [p.id for p in profiles]
    assert [item["score"] for item in results] == [75, 42.5]
    assert all(
        call.kwargs["commit"] is False
        for call in service.backup_service.audit_device_backup.await_args_list
    )


async def test_missing_system_profiles_fails_explicitly():
    repository = SimpleNamespace(list_enabled_system_profiles=AsyncMock(return_value=[]))
    service = HardeningService(repository)
    with pytest.raises(InvalidExecutionPayloadException, match="No hay perfiles"):
        await service.get_registration_profiles()
    with pytest.raises(InvalidExecutionPayloadException, match="No hay perfiles"):
        await service.execute_system_profiles_backup_audit(
            "config system global\nend", uuid4(), [], False
        )


async def test_second_profile_failure_propagates_without_committing():
    profiles = system_profiles()
    repository = SimpleNamespace(list_enabled_system_profiles=AsyncMock(return_value=profiles))
    service = HardeningService(repository)
    service.backup_service = SimpleNamespace(
        audit_device_backup=AsyncMock(side_effect=[
            {"id": uuid4(), "overall_score": 75}, RuntimeError("BP failed")
        ])
    )
    with pytest.raises(RuntimeError, match="BP failed"):
        await service.execute_system_profiles_backup_audit(
            "config system global\nend", uuid4(), [], False
        )
    calls = service.backup_service.audit_device_backup.await_args_list
    assert len(calls) == 2
    assert all(call.kwargs["commit"] is False for call in calls)


async def test_query_keeps_profile_identity_and_missing_snapshot():
    profiles = system_profiles()
    device_id = uuid4()
    report = HardeningFactory.build_report(
        device_id=device_id, profile_id=profiles[0].id,
        execution_type=ExecutionType.FULL_STANDARD, score=81.25,
        executed_at=datetime.now(timezone.utc), findings=[],
    )
    repository = SimpleNamespace(
        list_enabled_system_profiles=AsyncMock(return_value=profiles),
        get_latest_profile_reports=AsyncMock(return_value=[report]),
    )
    results = await ReportQueryService(repository).get_system_profile_snapshots(device_id)
    assert [item.profile_name for item in results] == ["JSON CIS", "JSON Fortinet BP"]
    assert results[0].snapshot.id == report.id
    assert results[0].snapshot.score == 81.25
    assert results[1].snapshot is None
    repository.get_latest_profile_reports.assert_awaited_once_with(
        device_id, [p.id for p in profiles]
    )


async def test_query_selects_latest_master_per_profile_for_only_requested_device():
    session = AsyncMock()
    result = Mock()
    result.scalars.return_value.all.return_value = []
    session.execute.return_value = result
    device_id, profile_id = uuid4(), uuid4()
    await HardeningRepository(session).get_latest_profile_reports(device_id, [profile_id])
    statement = session.execute.call_args.args[0]
    sql = str(statement.compile(dialect=postgresql.dialect()))
    assert "DISTINCT ON (hardening_audit_reports.profile_id)" in sql
    assert "hardening_audit_reports.partition_id IS NULL" in sql
    assert "hardening_audit_reports.device_id =" in sql
    assert "hardening_audit_reports.profile_id IN" in sql
    assert "ORDER BY hardening_audit_reports.profile_id, hardening_audit_reports.executed_at DESC, hardening_audit_reports.id DESC" in sql


async def test_profile_query_excludes_disabled_and_custom_profiles():
    session = AsyncMock()
    result = Mock()
    result.scalars.return_value.all.return_value = []
    session.execute.return_value = result
    await HardeningRepository(session).list_enabled_system_profiles()
    statement = session.execute.call_args.args[0]
    sql = str(statement.compile(dialect=postgresql.dialect()))
    assert "hardening_profiles.profile_type =" in sql
    assert "hardening_profiles.is_enabled IS true" in sql
    assert statement.compile().params["profile_type_1"] == "SYSTEM"


async def test_system_snapshot_endpoint_preserves_access_guard_and_response_shape():
    app = FastAPI()
    app.include_router(router)
    device_id = uuid4()
    profile = system_profiles()[0]
    api = SimpleNamespace(get_system_profile_snapshots=AsyncMock(return_value=[
        SystemProfileSnapshotResponse(
            profile_id=profile.id, profile_name=profile.name,
            standard=profile.standard, snapshot=None,
        )
    ]))
    app.dependency_overrides[get_hardening_api] = lambda: api
    app.dependency_overrides[validate_device_read_access] = lambda: device_id
    async with AsyncClient(transport=ASGITransport(app), base_url="http://test") as client:
        response = await client.get(f"/hardening/devices/{device_id}/snapshots/system")
        assert response.status_code == 200
        assert response.json() == [{
            "profile_id": str(profile.id), "profile_name": profile.name,
            "standard": profile.standard, "snapshot": None,
        }]
        api.get_system_profile_snapshots.assert_awaited_once_with(device_id)

        def deny_access():
            raise HTTPException(status_code=403, detail="Forbidden")

        app.dependency_overrides[validate_device_read_access] = deny_access
        api.get_system_profile_snapshots.reset_mock()
        response = await client.get(f"/hardening/devices/{device_id}/snapshots/system")
        assert response.status_code == 403
        api.get_system_profile_snapshots.assert_not_awaited()
