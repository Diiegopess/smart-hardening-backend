from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, update

from app.auth.dependencies import get_current_user
from app.core.rbac.context import AuthenticatedUser
from app.hardening.dependencies import (
    get_hardening_service,
    require_hardening_permission,
    resolve_authorized_system_profile_targets,
)
from app.hardening.models import AuditReport, HardeningProfile, ProfileType, RuleScope
from app.hardening.permissions import HardeningPermission
from app.hardening.router import router, refresh_device_system_snapshots
from app.hardening.schemas import AuditConnectionConfig
from app.hardening.repository import HardeningRepository
from app.hardening.service import HardeningService
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider
from tests.support.factories.device_factory import DeviceFactory
from tests.support.factories.hardening_factory import HardeningFactory
from tests.support.factories.user_factory import UserFactory

pytestmark = pytest.mark.asyncio


def connection():
    return AuditConnectionConfig(
        host="192.0.2.1", port=443, token="test-token",
        fortios_version="7.4.3", vdom="global", is_global=True,
    )


@pytest.mark.unit
async def test_refresh_endpoint_commits_all_reports_and_attributes_the_user():
    app = FastAPI()
    app.include_router(router)
    user = AuthenticatedUser(
        id=uuid4(), email="test@example.com", is_superuser=True,
        permissions={"hardening:execute"},
    )
    device_id, partition_id = uuid4(), uuid4()
    reports = [{
        "report_id": uuid4(), "profile_id": uuid4(),
        "profile_name": name, "score": score,
    } for name, score in (("JSON CIS", 75), ("JSON BP", 41))]
    repository = SimpleNamespace(commit=AsyncMock(), rollback=AsyncMock())
    service = SimpleNamespace(
        repository=repository,
        execute_system_profiles_live_audit=AsyncMock(return_value=reports),
    )
    target = (connection(), [(partition_id, "root")])
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_hardening_service] = lambda: service
    app.dependency_overrides[resolve_authorized_system_profile_targets] = lambda: target
    async with AsyncClient(transport=ASGITransport(app), base_url="http://test") as client:
        response = await client.post(f"/hardening/devices/{device_id}/snapshots/system")
        assert response.status_code == 201, response.text
        assert [item["profile_name"] for item in response.json()] == ["JSON CIS", "JSON BP"]
        service.execute_system_profiles_live_audit.assert_awaited_once_with(
            device_id=device_id, connection_config=target[0],
            partition_targets=target[1], executed_by=user.id,
        )
        repository.commit.assert_awaited_once()
        repository.rollback.assert_not_awaited()

        async def deny_resource():
            raise HTTPException(status_code=403, detail="Access denied")

        app.dependency_overrides[resolve_authorized_system_profile_targets] = deny_resource
        service.execute_system_profiles_live_audit.reset_mock()
        response = await client.post(f"/hardening/devices/{device_id}/snapshots/system")
        assert response.status_code == 403
        service.execute_system_profiles_live_audit.assert_not_awaited()


@pytest.mark.unit
async def test_refresh_rolls_back_all_reports_when_a_profile_fails():
    repository = SimpleNamespace(commit=AsyncMock(), rollback=AsyncMock())
    service = SimpleNamespace(
        repository=repository,
        execute_system_profiles_live_audit=AsyncMock(side_effect=RuntimeError("BP failed")),
    )
    user = AuthenticatedUser(id=uuid4(), email="test@example.com", permissions={"hardening:execute"})
    with pytest.raises(RuntimeError, match="BP failed"):
        await refresh_device_system_snapshots(
            device_id=uuid4(), current_user=user, target_data=(connection(), []), service=service
        )
    repository.rollback.assert_awaited_once()
    repository.commit.assert_not_awaited()


@pytest.mark.unit
async def test_resolver_uses_all_active_partitions_and_rejects_offline_or_inactive_devices():
    device_id = uuid4()
    user = AuthenticatedUser(id=uuid4(), email="test@example.com", is_superuser=True)
    devices_api = SimpleNamespace(
        get_device_by_id=AsyncMock(return_value=SimpleNamespace(id=device_id)),
        get_connection_data=AsyncMock(return_value=None),
    )
    for has_connection in (False, True):
        if has_connection:
            conn = SimpleNamespace(
                host="192.0.2.1", port=443, decrypted_token="test-token",
                fortios_version="7.4.3", serial_number="FGT123", has_vdom_enabled=True,
                has_disk=False, max_vdoms=10, has_dedicated_mgmt=False,
                hardware_model="FGT60F", api_capabilities={}, interfaces=[],
            )
            devices_api.get_connection_data.return_value = conn
            active = SimpleNamespace(id=uuid4(), name="root", is_active=True)
            inactive = SimpleNamespace(id=uuid4(), name="old", is_active=False)
            devices_api.get_device_partitions = AsyncMock(return_value=[active, inactive])
            _, targets = await resolve_authorized_system_profile_targets(
                device_id, user, devices_api, SimpleNamespace()
            )
            assert targets == [(active.id, "root")]
        else:
            with pytest.raises(HTTPException) as error:
                await resolve_authorized_system_profile_targets(
                    device_id, user, devices_api, SimpleNamespace()
                )
            assert error.value.status_code == 404


@pytest.mark.unit
async def test_refresh_dependency_requires_execute_permission():
    dependency = require_hardening_permission(HardeningPermission.EXECUTE)
    user = AuthenticatedUser(
        id=uuid4(), email="reader@example.com", permissions={"hardening:read", "devices:update"}
    )
    with pytest.raises(HTTPException) as error:
        await dependency(current_user=user)
    assert error.value.status_code == 403


@pytest.mark.integration
async def test_live_refresh_persists_each_profile_and_rolls_back_partial_failures(db_session):
    await db_session.execute(
        update(HardeningProfile).where(HardeningProfile.profile_type == ProfileType.SYSTEM)
        .values(is_enabled=False)
    )
    profiles = []
    for standard in ("CIS", "FORTINET_BP"):
        rule = HardeningFactory.build_rule(
            scope=RuleScope.GLOBAL, standard=standard,
            rule_spec={"checks": [{"field": "hostname", "operator": "equals", "expected": "test"}]},
        )
        profile = await HardeningFactory.create_profile(
            db_session, profile_type=ProfileType.SYSTEM, standard=standard, rules=[rule]
        )
        profiles.append(profile)
    device = await DeviceFactory.create(db_session)
    device_id = device.id
    user = await UserFactory.create_user(db_session, with_credentials=False)
    for profile in profiles:
        await HardeningFactory.create_report(
            db_session, device_id=device.id, profile_id=profile.id,
            executed_at=datetime.now(timezone.utc) - timedelta(days=1),
        )
    await db_session.commit()

    fetcher = SimpleNamespace(
        provider=FortinetSyntaxProvider(),
        fetch_endpoints_data=AsyncMock(return_value={
            "system/global": {"results": {"hostname": "test"}}
        }),
    )
    service = HardeningService(HardeningRepository(db_session), fetcher=fetcher)
    conn = connection().model_copy(update={
        "api_capabilities": FortinetSyntaxProvider().get_api_capabilities("7.4.3")
    })
    current_user = AuthenticatedUser(
        id=user.id, email=user.email, is_superuser=True, permissions={"hardening:execute"}
    )
    results = await refresh_device_system_snapshots(
        device_id=device.id, current_user=current_user, target_data=(conn, []), service=service
    )
    assert {item["profile_id"] for item in results} == {p.id for p in profiles}
    assert all(item["score"] == 100 for item in results)
    snapshots = await service.get_system_profile_snapshots(device.id)
    assert {item.snapshot.id for item in snapshots} == {item["report_id"] for item in results}
    assert all(item.snapshot.executed_by == user.id for item in snapshots)
    assert await db_session.scalar(
        select(func.count(AuditReport.id)).where(AuditReport.device_id == device_id)
    ) == 4
    await db_session.commit()

    fetcher.fetch_endpoints_data.side_effect = [
        {"system/global": {"results": {"hostname": "test"}}}, RuntimeError("Second profile failed")
    ]
    with pytest.raises(RuntimeError, match="Second profile failed"):
        await refresh_device_system_snapshots(
            device_id=device.id, current_user=current_user, target_data=(conn, []), service=service
        )
    assert await db_session.scalar(
        select(func.count(AuditReport.id)).where(AuditReport.device_id == device_id)
    ) == 4
