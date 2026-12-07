import asyncio
import uuid
from uuid import uuid4
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient

from app.auth.dependencies import get_current_user
from app.core.rbac.context import AuthenticatedUser
from app.devices.models import Device
from app.hardening.dependencies import (
    get_hardening_service,
    resolve_authorized_device_connection,
    resolve_authorized_full_device_targets,
    resolve_authorized_partition_target,
)
from app.hardening.models import RuleScope, RuleSeverity
from app.hardening.exceptions import AuditAlreadyRunningException
from app.hardening.repository import HardeningRepository
from app.hardening.schemas import AuditConnectionConfig, AuditReportListResponse, AuditReportResponse
from app.hardening.service import HardeningService
from app.hardening.services.live_audit_service import LiveAuditService
from app.infrastructure.cache.redis import (
    device_operation_lock,
    get_device_operation_status,
)
from app.main import app
from tests.support.factories.device_factory import DeviceFactory
from tests.support.factories.hardening_factory import HardeningFactory
from tests.support.factories.user_factory import UserFactory


class FakeRedis:
    def __init__(self) -> None:
        self.held: dict[str, str] = {}

    async def set(self, name: str, value: str, *, nx: bool, ex: int) -> bool:
        assert nx is True
        assert ex == 300
        if name in self.held:
            return False
        self.held[name] = value
        return True

    async def get(self, name: str) -> str | None:
        return self.held.get(name)

    async def mget(self, names: list[str]) -> list[str | None]:
        return [self.held.get(name) for name in names]

    async def eval(self, script: str, _numkeys: int, name: str, owner: str, *_args) -> int:
        if self.held.get(name) != owner:
            return 0
        if '"expire"' in script:
            return 1
        del self.held[name]
        return 1


@pytest.mark.unit
@pytest.mark.anyio
async def test_live_fetch_preserves_alias_precedence_and_default_provenance(monkeypatch):
    import json

    from app.hardening.engine.entity_records import FieldResolver
    from app.hardening.engine.evaluator import HardeningEvaluator
    from app.hardening.engine.pipeline import AuditEvaluationPipeline
    from app.infrastructure.integrations.fortinet.client import FortiOSRawHttpClient
    from app.infrastructure.integrations.fortinet.fetcher import FortinetConfigFetcher
    from app.infrastructure.integrations.fortinet.normalizers.network_normalizer import FortinetNetworkNormalizer
    from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider

    sections = {
        "test/demo": {
            "entity_type": "single_record",
            "field_aliases": {"mode": ["old-mode"]},
            "defaults": [{"version_constraint": "*", "values": {"enabled": "yes"}}],
        }
    }
    provider = FortinetSyntaxProvider()
    provider._entity_sections = sections
    monkeypatch.setattr(
        FortiOSRawHttpClient, "get_raw_text",
        AsyncMock(return_value=json.dumps({"results": {"mode": "new", "old-mode": "old"}})),
    )
    rule = SimpleNamespace(
        id=uuid4(), code="TEST", name="Test", scope=RuleScope.GLOBAL,
        default_severity=RuleSeverity.MEDIUM, target_entity="test/demo",
        rule_spec={"checks": [
            {"field": "mode", "operator": "equals", "value": "new"},
            {"field": "enabled", "operator": "equals", "value": "yes"},
        ]},
    )
    service = LiveAuditService(
        repository=None,
        rule_resolver=SimpleNamespace(filter_for_device=lambda **_: ([rule], [])),
        pipeline=AuditEvaluationPipeline(
            evaluator=HardeningEvaluator(field_resolver=FieldResolver(sections_profile=sections))
        ),
        fetcher=FortinetConfigFetcher(provider=provider),
        syntax_provider=provider,
        network_normalizer=FortinetNetworkNormalizer(),
    )
    config = AuditConnectionConfig(
        host="example.test", port=443, token="test-token", fortios_version="7.4.0",
        vdom="global", is_global=True,
        api_capabilities={"test/demo": {"endpoint": "cmdb/test/demo", "scope_context": "chassis"}},
    )
    result, findings = await service._evaluate_scope(
        rules=[rule], connection_config=config, is_global_scope=True,
        target_vdom_name="global", raw_config=None, partition_id=None,
    )
    assert result.total_passed == 1
    assert findings[0]["defaulted_fields"] == {"test/demo.enabled": "yes"}


@pytest.mark.unit
@pytest.mark.anyio
async def test_live_evaluation_fetches_entities_needed_by_deterministic_rule():
    from app.hardening.engine.pipeline import AuditEvaluationPipeline
    from app.infrastructure.integrations.fortinet.normalizers.network_normalizer import FortinetNetworkNormalizer

    rule = SimpleNamespace(
        id=uuid4(), code="LOG", name="Logging", scope=RuleScope.GLOBAL,
        default_severity=RuleSeverity.MEDIUM,
        target_entity="log/fortianalyzer/setting",
        rule_spec={
            "quantifier": "any",
            "entities": ["log/fortianalyzer/setting", "log/syslogd/setting"],
            "checks": [{"field": "status", "operator": "equals", "value": "enable"}],
        },
    )
    async def fetch_endpoints_data(**kwargs):
        entity = next(iter(kwargs["endpoint_targets"]))
        status = "enable" if entity == "log/syslogd/setting" else "disable"
        return {entity: {"results": {"status": status}}}

    fetcher = SimpleNamespace(fetch_endpoints_data=AsyncMock(side_effect=fetch_endpoints_data))
    service = LiveAuditService(
        repository=None,
        rule_resolver=SimpleNamespace(filter_for_device=lambda **_: ([rule], [])),
        pipeline=AuditEvaluationPipeline(),
        fetcher=fetcher,
        syntax_provider=None,
        network_normalizer=FortinetNetworkNormalizer(),
    )
    config = AuditConnectionConfig(
        host="example.test", port=443, token="test-token",
        fortios_version="7.4.0", vdom="global", is_global=True,
    )
    result, findings = await service._evaluate_scope(
        rules=[rule], connection_config=config, is_global_scope=True,
        target_vdom_name="global", raw_config=None, partition_id=None,
    )
    assert fetcher.fetch_endpoints_data.await_count == 2
    assert result.total_passed == 1
    assert findings[0]["status"].value == "PASSED"


@pytest.mark.unit
@pytest.mark.anyio
async def test_live_vdom_rule_fetches_chassis_precondition_in_global_scope():
    from app.hardening.engine.pipeline import AuditEvaluationPipeline
    from app.infrastructure.integrations.fortinet.normalizers.network_normalizer import FortinetNetworkNormalizer

    rule = SimpleNamespace(
        id=uuid4(), code="PRE", name="Precondition", scope=RuleScope.VDOM,
        default_severity=RuleSeverity.MEDIUM, target_entity="system/zone",
        rule_spec={
            "quantifier": "all",
            "precondition": {"__entity__": "system/ha", "mode": "a-p"},
            "checks": [{"field": "intrazone", "operator": "equals", "value": "deny"}],
        },
    )
    async def fetch_endpoints_data(**kwargs):
        entity, target = next(iter(kwargs["endpoint_targets"].items()))
        assert target == ("global" if entity == "system/ha" else "sales")
        results = {"mode": "a-p"} if entity == "system/ha" else [
            {"name": "zone", "intrazone": "deny"}
        ]
        return {entity: {"results": results}}

    fetcher = SimpleNamespace(fetch_endpoints_data=AsyncMock(side_effect=fetch_endpoints_data))
    service = LiveAuditService(
        repository=None,
        rule_resolver=SimpleNamespace(filter_for_device=lambda **_: ([rule], [])),
        pipeline=AuditEvaluationPipeline(), fetcher=fetcher, syntax_provider=None,
        network_normalizer=FortinetNetworkNormalizer(),
    )
    config = AuditConnectionConfig(
        host="example.test", port=443, token="test-token", fortios_version="7.4.0",
        vdom="sales", is_global=False, has_vdom_enabled=True,
        api_capabilities={
            "system/zone": {"scope_context": "vdom"},
            "system/ha": {"scope_context": "chassis"},
        },
    )
    result, _ = await service._evaluate_scope(
        rules=[rule], connection_config=config, is_global_scope=False,
        target_vdom_name="sales", raw_config=None, partition_id=None,
    )
    assert fetcher.fetch_endpoints_data.await_count == 2
    assert result.total_passed == 1


@pytest.mark.anyio
async def test_live_audit_lock_acquires_and_exposes_operation():
    redis_client = FakeRedis()
    device_id = uuid4()

    async with device_operation_lock(redis_client, device_id, "live_audit"):
        assert await get_device_operation_status(redis_client, device_id) == "live_audit"

    assert redis_client.held == {}


@pytest.mark.anyio
async def test_live_audit_lock_releases_when_provider_raises():
    redis_client = FakeRedis()
    service = LiveAuditService.__new__(LiveAuditService)
    service.lock_client = redis_client
    service.rule_resolver = SimpleNamespace(resolve=AsyncMock(return_value=[]))
    service._run_scope_audit = AsyncMock(side_effect=RuntimeError("provider failed"))

    with pytest.raises(RuntimeError, match="provider failed"):
        await service.execute_device_audit(
            device_id=uuid4(),
            execution_type=None,
            connection_config=None,
        )

    assert redis_client.held == {}


@pytest.mark.anyio
async def test_live_audit_locks_are_independent_between_devices():
    redis_client = FakeRedis()
    first_device_id, second_device_id = uuid4(), uuid4()

    async with device_operation_lock(redis_client, first_device_id, "live_audit"):
        async with device_operation_lock(redis_client, second_device_id, "live_audit"):
            assert len(redis_client.held) == 2

    assert redis_client.held == {}


@pytest.mark.anyio
async def test_live_audit_rejects_an_existing_lock_with_domain_conflict():
    redis_client = FakeRedis()
    service = LiveAuditService.__new__(LiveAuditService)
    service.lock_client = redis_client
    device_id = uuid4()

    async with device_operation_lock(redis_client, device_id, "live_audit"):
        with pytest.raises(AuditAlreadyRunningException) as raised:
            async with service._device_audit_lock(device_id):
                pass

    assert raised.value.status_code == 409


@pytest.mark.anyio
async def test_live_audit_release_does_not_remove_a_new_lock_owner():
    redis_client = FakeRedis()
    device_id = uuid4()
    lock_key = f"lock:device:operation:{device_id}"

    async with device_operation_lock(redis_client, device_id, "live_audit"):
        redis_client.held[lock_key] = "replacement-owner"

    assert redis_client.held[lock_key] == "replacement-owner"


class BlockingFetcher:
    def __init__(self) -> None:
        from app.infrastructure.integrations.fortinet.provider import (
            FortinetSyntaxProvider,
        )

        self.provider = FortinetSyntaxProvider()
        self.entered = asyncio.Event()
        self.finish = asyncio.Event()

    async def fetch_endpoints_data(self, **_kwargs):
        self.entered.set()
        await self.finish.wait()
        return {"system/global": {"results": {"hostname": "lock-test-firewall"}}}


@pytest.mark.integration
@pytest.mark.anyio
async def test_second_concurrent_device_audit_returns_http_409(
    async_client: AsyncClient,
    db_session,
):
    device = await DeviceFactory.create(
        db_session,
        name=f"Concurrent audit {uuid4().hex[:8]}",
        host=f"192.0.2.{10 + (uuid4().int % 200)}",
        serial_number=f"FGT-LOCK-{uuid4().hex[:8]}",
    )
    user_id = uuid4()
    await UserFactory.create_user(
        db_session,
        id=user_id,
        email="live-audit-admin@example.com",
    )
    standard = "LOCK-" + uuid4().hex[:8]
    await HardeningFactory.create_rule(
        db_session,
        standard=standard,
        scope=RuleScope.GLOBAL,
        default_severity=RuleSeverity.HIGH,
        target_entity="system/global",
        rule_spec={
            "type": "single_record",
            "target_path": "results",
            "checks": [
                {
                    "field": "hostname",
                    "operator": "equals",
                    "expected": "lock-test-firewall",
                }
            ],
        },
    )
    fetcher = BlockingFetcher()
    service = HardeningService(
        HardeningRepository(db_session),
        fetcher=fetcher,
        lock_client=FakeRedis(),
    )
    previous_user = app.dependency_overrides.get(get_current_user)
    previous_service = app.dependency_overrides.get(get_hardening_service)
    previous_connection = app.dependency_overrides.get(
        resolve_authorized_device_connection
    )
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=user_id,
        email="live-audit-admin@example.com",
        is_superuser=True,
        permissions={"hardening:execute"},
    )
    app.dependency_overrides[get_hardening_service] = lambda: service
    app.dependency_overrides[resolve_authorized_device_connection] = lambda: (
        AuditConnectionConfig(
            host=device.host,
            port=device.port,
            token="test-token",
            fortios_version="7.2",
            serial_number=device.serial_number,
            vdom="global",
            is_global=True,
            has_vdom_enabled=False,
            api_capabilities=fetcher.provider.get_api_capabilities("7.2"),
        )
    )
    payload = {
        "device_id": str(device.id),
        "standard": standard,
    }

    try:
        first_request = asyncio.create_task(
            async_client.post("/api/v1/hardening/audit/device", json=payload)
        )
        await asyncio.wait_for(fetcher.entered.wait(), timeout=5)

        second_response = await async_client.post(
            "/api/v1/hardening/audit/device",
            json=payload,
        )
        fetcher.finish.set()
        first_response = await asyncio.wait_for(first_request, timeout=10)
    finally:
        fetcher.finish.set()
        if previous_user is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous_user
        if previous_service is None:
            app.dependency_overrides.pop(get_hardening_service, None)
        else:
            app.dependency_overrides[get_hardening_service] = previous_service
        if previous_connection is None:
            app.dependency_overrides.pop(
                resolve_authorized_device_connection, None
            )
        else:
            app.dependency_overrides[
                resolve_authorized_device_connection
            ] = previous_connection

    assert second_response.status_code == 409, second_response.text
    assert first_response.status_code == 200, first_response.text


@pytest.mark.integration
@pytest.mark.anyio
async def test_full_audit_returns_all_vdom_reports_without_persisting(
    async_client: AsyncClient, db_session, monkeypatch
):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from sqlalchemy import select

    from app.devices.models import DevicePartition
    from app.hardening.models import AuditReport
    from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider

    device = await DeviceFactory.create(db_session)
    actor = await UserFactory.create_user(db_session, with_credentials=False)
    rule = await HardeningFactory.create_rule(
        db_session,
        scope=RuleScope.VDOM,
        target_entity="vpn/ssl/settings",
        rule_spec={
            "checks": [
                {"field": "status", "operator": "equals", "expected": "disable"},
                {"field": "port", "operator": "equals", "expected": 443},
            ]
        },
    )
    profile = await HardeningFactory.create_profile(db_session, rules=[rule])
    partitions = [
        DevicePartition(id=uuid4(), device_id=device.id, name=name)
        for name in ("root", "CONTABLE")
    ]
    db_session.add_all(partitions)
    await db_session.flush()
    config = AuditConnectionConfig(
        host=device.host,
        port=device.port,
        token="test-token",
        fortios_version="7.2.8",
        vdom="global",
        is_global=True,
        has_vdom_enabled=True,
        api_capabilities=FortinetSyntaxProvider().get_api_capabilities("7.2.8"),
    )
    fetcher = SimpleNamespace(
        provider=FortinetSyntaxProvider(),
        fetch_endpoints_data=AsyncMock(
            return_value={
                "vpn/ssl/settings": {"results": {"status": "disable", "port": 8443}}
            }
        ),
    )
    service = HardeningService(HardeningRepository(db_session), fetcher=fetcher)
    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user,
        lambda: AuthenticatedUser(
            id=actor.id, email=actor.email, is_superuser=True,
            permissions={"hardening:execute", "hardening:read"},
        ),
    )
    monkeypatch.setitem(app.dependency_overrides, get_hardening_service, lambda: service)
    monkeypatch.setitem(
        app.dependency_overrides,
        resolve_authorized_full_device_targets,
        lambda: (config, [(partition.id, partition.name) for partition in partitions]),
    )

    response = await async_client.post(
        "/api/v1/hardening/audit/device/full",
        json={
            "device_id": str(device.id),
            "profile_id": str(profile.id),
            "execution_type": "ASSIGNED_PROFILE",
        },
    )

    assert response.status_code == 200, response.text
    report = response.json()
    assert report["global_chassis_report"]["findings"] == []
    assert report["overall_score"] == 0.0
    assert len(report["partition_reports"]) == 2
    for partition_report in report["partition_reports"]:
        assert partition_report["report_id"] == report["id"]
        assert partition_report["total_failed"] == 1
        assert partition_report["findings"][0]["status"] == "FAILED"
        assert partition_report["findings"][0]["scope"] == "VDOM"
        assert partition_report["findings"][0]["partition_id"] == partition_report["partition_id"]
        assert (
            partition_report["findings"][0]["partition_name"]
            == partition_report["partition_name"]
        )

    # Las auditorias del modulo Hardening son volatiles: no generan historial ni snapshot.
    assert await service.get_report_by_id(report["id"]) is None
    detail_response = await async_client.get(f"/api/v1/hardening/reports/{report['id']}")
    assert detail_response.status_code == 404, detail_response.text
    history = await async_client.get(
        "/api/v1/hardening/reports", params={"device_id": str(device.id)}
    )
    assert history.status_code == 200, history.text
    assert history.json() == []

    target = partitions[1]
    monkeypatch.setitem(
        app.dependency_overrides,
        resolve_authorized_partition_target,
        lambda: (
            config.model_copy(update={"vdom": target.name, "is_global": False}),
            device.id,
            target.name,
        ),
    )
    standalone = await async_client.post(
        "/api/v1/hardening/audit/partition",
        json={
            "partition_id": str(target.id),
            "profile_id": str(profile.id),
            "execution_type": "ASSIGNED_PROFILE",
        },
    )
    assert standalone.status_code == 200, standalone.text
    assert standalone.json()["partition_name"] == "CONTABLE"
    assert standalone.json()["findings"][0]["scope"] == "VDOM"
    assert standalone.json()["findings"][0]["partition_id"] == str(target.id)
    assert standalone.json()["findings"][0]["partition_name"] == "CONTABLE"
    persisted = (
        await db_session.execute(select(AuditReport).where(AuditReport.device_id == device.id))
    ).scalars().all()
    assert persisted == []
