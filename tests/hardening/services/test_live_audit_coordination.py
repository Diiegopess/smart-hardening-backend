from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
import respx

from app.auth.dependencies import get_current_user
from app.core.rbac.context import AuthenticatedUser
from app.hardening.dependencies import (
    get_hardening_service,
    resolve_authorized_full_device_targets,
    resolve_authorized_partition_target,
    resolve_authorized_system_profile_targets,
)
from app.hardening.exceptions import HardeningException, InvalidExecutionPayloadException
from app.hardening.models import ExecutionType, FindingStatus, RuleScope
from app.hardening.repository import HardeningRepository
from app.hardening.schemas import AuditConnectionConfig, AuditReportResponse
from app.hardening.service import HardeningService
from app.infrastructure.integrations.exceptions import IntegrationHTTPError
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider
from app.infrastructure.integrations.fortinet.fetcher import FortinetConfigFetcher
from app.main import app
from tests.support.factories.hardening_factory import HardeningFactory


pytestmark = [pytest.mark.unit, pytest.mark.anyio]


@pytest.fixture
def audit_setup():
    rules = [
        HardeningFactory.build_rule(
            id=uuid4(),
            scope=RuleScope.GLOBAL,
            target_entity="system/global",
            rule_spec={
                "checks": [
                    {"field": "hostname", "operator": "equals", "value": "test"}
                ]
            },
        ),
        HardeningFactory.build_rule(
            id=uuid4(),
            scope=RuleScope.VDOM,
            target_entity="vpn/ssl/settings",
            rule_spec={
                "checks": [
                    {"field": "status", "operator": "equals", "value": "disable"},
                    {"field": "port", "operator": "equals", "value": 443},
                ]
            },
        ),
    ]

    async def save_report(**data):
        return SimpleNamespace(
            id=uuid4(),
            executed_at=datetime.now(timezone.utc),
            findings=data["findings_data"],
            **{key: value for key, value in data.items() if key != "findings_data"},
        )

    repository = SimpleNamespace(
        get_all_active_rules=AsyncMock(return_value=rules),
        save_audit_report=AsyncMock(side_effect=save_report),
        build_audit_report=AsyncMock(side_effect=save_report),
    )
    fetcher = SimpleNamespace(
        provider=FortinetSyntaxProvider(),
        fetch_endpoints_data=AsyncMock(
            return_value={
                "system/global": {"results": {"hostname": "test"}},
                "vpn/ssl/settings": {"results": {"status": "disable", "port": 8443}},
            }
        ),
    )
    connection = AuditConnectionConfig(
        host="192.0.2.1",
        port=443,
        token="test-token",
        fortios_version="7.2.8",
        vdom="global",
        is_global=True,
        has_vdom_enabled=True,
        api_capabilities=FortinetSyntaxProvider().get_api_capabilities("7.2.8"),
    )
    service = HardeningService(repository, fetcher=fetcher)
    return service, repository, fetcher, connection


async def test_full_audit_routes_scopes_and_counts_partial_controls(audit_setup):
    service, repository, fetcher, connection = audit_setup
    partitions = [(uuid4(), "root"), (uuid4(), "CONTABLE")]

    result = await service.execute_full_device_audit(
        device_id=uuid4(),
        execution_type=ExecutionType.FULL_STANDARD,
        connection_config=connection,
        partition_targets=partitions,
    )

    assert result["global_chassis_report"]["total_passed"] == 1
    assert len(result["partition_reports"]) == 2
    assert [report["partition_name"] for report in result["partition_reports"]] == [
        "root", "CONTABLE"
    ]
    assert all(report["total_partial"] == 1 for report in result["partition_reports"])
    assert all(len(report["findings"]) == 1 for report in result["partition_reports"])
    assert repository.build_audit_report.await_count == 1
    assert [
        call.kwargs["endpoint_targets"]
        for call in fetcher.fetch_endpoints_data.await_args_list
    ] == [
        {"system/global": "global"},
        {"vpn/ssl/settings": "root"},
        {"vpn/ssl/settings": "CONTABLE"},
    ]


@pytest.mark.parametrize("persist", [False, True])
@respx.mock
async def test_standalone_full_audit_collects_global_and_root_rules(audit_setup, persist):
    service, repository, _, connection = audit_setup
    connection = connection.model_copy(update={"has_vdom_enabled": False})
    service.live_service.fetcher = FortinetConfigFetcher()
    global_route = respx.get(
        "https://192.0.2.1:443/api/v2/cmdb/system/global",
        params={"include_default": "1"},
    ).mock(return_value=httpx.Response(200, json={"results": {"hostname": "test"}}))
    root_route = respx.get(
        "https://192.0.2.1:443/api/v2/cmdb/vpn.ssl/settings",
        params={"include_default": "1"},
    ).mock(return_value=httpx.Response(
        200, json={"results": {"status": "disable", "port": 8443}},
    ))

    result = await service.execute_full_device_audit(
        device_id=uuid4(), execution_type=ExecutionType.FULL_STANDARD,
        connection_config=connection, partition_targets=[], persist=persist, commit=False,
    )

    assert global_route.call_count == root_route.call_count == 1
    assert all("vdom" not in call.request.url.params for call in respx.calls)
    report = result["global_chassis_report"]
    assert report["total_passed"] == 1
    assert report["total_partial"] == 1
    assert len(report["findings"]) == 2
    assert result["partition_reports"] == []
    assert result["overall_score"] == report["score"] == 75
    if persist:
        repository.save_audit_report.assert_awaited_once()
        assert repository.save_audit_report.await_args.kwargs["commit"] is False
        repository.build_audit_report.assert_not_awaited()
    else:
        repository.build_audit_report.assert_awaited_once()
        repository.save_audit_report.assert_not_awaited()


async def test_standalone_chassis_only_audit_does_not_include_root_rules(audit_setup):
    service, _, fetcher, connection = audit_setup
    connection = connection.model_copy(update={"has_vdom_enabled": False})
    report = await service.execute_device_audit(
        device_id=uuid4(), execution_type=ExecutionType.FULL_STANDARD,
        connection_config=connection,
    )
    assert report.total_passed == 1
    assert len(report.findings) == 1
    assert [call.kwargs["endpoint_targets"] for call in fetcher.fetch_endpoints_data.await_args_list] == [
        {"system/global": "root"},
    ]


async def test_standalone_full_audit_evaluates_root_only_profiles(audit_setup):
    service, repository, fetcher, connection = audit_setup
    connection = connection.model_copy(update={"has_vdom_enabled": False})
    root_rule = repository.get_all_active_rules.return_value[1]
    repository.get_all_active_rules.return_value = [root_rule]
    result = await service.execute_full_device_audit(
        device_id=uuid4(), execution_type=ExecutionType.FULL_STANDARD,
        connection_config=connection, partition_targets=[],
    )
    assert result["global_chassis_report"]["total_partial"] == 1
    assert len(result["global_chassis_report"]["findings"]) == 1
    assert result["overall_score"] == 50
    assert [call.kwargs["endpoint_targets"] for call in fetcher.fetch_endpoints_data.await_args_list] == [
        {"vpn/ssl/settings": "root"},
    ]


async def test_standalone_root_rule_without_capability_is_not_silently_omitted(audit_setup):
    service, repository, fetcher, connection = audit_setup
    capabilities = dict(connection.api_capabilities)
    capabilities.pop("vpn/ssl/settings")
    connection = connection.model_copy(update={
        "has_vdom_enabled": False, "api_capabilities": capabilities,
    })
    result = await service.execute_full_device_audit(
        device_id=uuid4(), execution_type=ExecutionType.FULL_STANDARD,
        connection_config=connection, partition_targets=[],
    )
    report = result["global_chassis_report"]
    assert report["total_passed"] == report["total_not_applicable"] == 1
    na = [finding for finding in report["findings"] if finding["status"] is FindingStatus.NOT_APPLICABLE]
    assert len(na) == 1
    assert "vpn/ssl/settings" in na[0]["reason"]
    assert fetcher.fetch_endpoints_data.await_count == 1


@pytest.mark.parametrize("missing", [False, True])
@respx.mock
async def test_live_audit_handles_fortiguard_logging_dependency(audit_setup, missing):
    service, repository, _, connection = audit_setup
    rule = HardeningFactory.build_rule(
        scope=RuleScope.GLOBAL,
        target_entity="log/fortianalyzer/setting",
        rule_spec={
            "entities": ["log/fortianalyzer/setting", "log/fortiguard/setting"],
            "quantifier": "any",
            "checks": [{"field": "status", "operator": "equals", "value": "enable"}],
        },
    )
    repository.get_all_active_rules.return_value = [rule]
    capabilities = FortinetSyntaxProvider().get_api_capabilities("7.2.8")
    if missing:
        capabilities.pop("log/fortiguard/setting", None)
    connection = connection.model_copy(update={
        "has_vdom_enabled": False, "api_capabilities": capabilities,
    })
    service.live_service.fetcher = FortinetConfigFetcher()
    analyzer = respx.get("https://192.0.2.1:443/api/v2/cmdb/log.fortianalyzer/setting").mock(
        return_value=httpx.Response(200, json={"results": {"status": "disable"}})
    )
    fortiguard = respx.get("https://192.0.2.1:443/api/v2/cmdb/log.fortiguard/setting").mock(
        return_value=httpx.Response(200, json={"results": {"status": "enable"}})
    )
    result = await service.execute_full_device_audit(
        device_id=uuid4(), execution_type=ExecutionType.FULL_STANDARD,
        connection_config=connection, partition_targets=[],
    )
    report = result["global_chassis_report"]
    if missing:
        assert report["total_not_applicable"] == 1
        assert "log/fortiguard/setting" in report["findings"][0]["reason"]
        assert not analyzer.called and not fortiguard.called
    else:
        assert report["total_passed"] == 1
        assert analyzer.called and fortiguard.called


@respx.mock
async def test_system_snapshot_refresh_uses_fortiguard_logging_capability(audit_setup, monkeypatch):
    service, repository, _, connection = audit_setup
    profile = SimpleNamespace(id=uuid4(), name="CIS", standard="CIS")
    rule = HardeningFactory.build_rule(
        scope=RuleScope.GLOBAL,
        target_entity="log/fortianalyzer/setting",
        rule_spec={
            "entities": ["log/fortianalyzer/setting", "log/fortiguard/setting"],
            "quantifier": "any",
            "checks": [{"field": "status", "operator": "equals", "value": "enable"}],
        },
    )
    service.get_registration_profiles = AsyncMock(return_value=[profile])
    service.live_service.rule_resolver.resolve = AsyncMock(return_value=[rule])
    service.live_service.fetcher = FortinetConfigFetcher()
    repository.commit = AsyncMock()
    repository.rollback = AsyncMock()
    connection = connection.model_copy(update={"has_vdom_enabled": False})
    respx.get("https://192.0.2.1:443/api/v2/cmdb/log.fortianalyzer/setting").respond(
        200, json={"results": {"status": "disable"}}
    )
    fortiguard = respx.get(
        "https://192.0.2.1:443/api/v2/cmdb/log.fortiguard/setting"
    ).respond(200, json={"results": {"status": "enable"}})
    monkeypatch.setitem(
        app.dependency_overrides, get_current_user,
        lambda: AuthenticatedUser(id=uuid4(), email="auditor@example.com", is_superuser=True),
    )
    monkeypatch.setitem(app.dependency_overrides, get_hardening_service, lambda: service)
    monkeypatch.setitem(
        app.dependency_overrides, resolve_authorized_system_profile_targets,
        lambda: (connection, []),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        response = await client.post(
            f"/api/v1/hardening/devices/{uuid4()}/snapshots/system"
        )
    assert response.status_code == 201, response.text
    assert response.json()[0]["score"] == 100
    assert fortiguard.called
    repository.commit.assert_awaited_once()
    repository.rollback.assert_not_awaited()


async def test_only_persisted_full_audit_saves_and_registration_defers_commit(audit_setup):
    service, repository, _, connection = audit_setup
    audit_args = dict(
        execution_type=ExecutionType.FULL_STANDARD,
        connection_config=connection,
        partition_targets=[(uuid4(), "root")],
    )

    # Auditoria manual del modulo Hardening: volatil, no genera historial.
    await service.execute_full_device_audit(device_id=uuid4(), **audit_args)
    repository.save_audit_report.assert_not_awaited()
    repository.build_audit_report.assert_awaited_once()

    # Registro/actualizacion del dispositivo: persiste respetando el control transaccional.
    for commit in (False, True):
        await service.execute_full_device_audit(
            device_id=uuid4(), commit=commit, persist=True, **audit_args
        )
        assert repository.save_audit_report.await_args.kwargs["commit"] is commit


@pytest.mark.parametrize("capabilities", [None, {}, {"other/resource": {}}])
async def test_live_audit_never_fetches_entities_missing_from_persisted_capabilities(
    audit_setup, capabilities
):
    service, repository, fetcher, connection = audit_setup
    connection = connection.model_copy(update={"api_capabilities": capabilities})
    result = await service.execute_full_device_audit(
        device_id=uuid4(),
        execution_type=ExecutionType.FULL_STANDARD,
        connection_config=connection,
        partition_targets=[(uuid4(), "root")],
    )
    fetcher.fetch_endpoints_data.assert_not_awaited()
    findings = repository.build_audit_report.await_args.kwargs["findings_data"]
    assert len(findings) == 2
    assert all(f["status"] is FindingStatus.NOT_APPLICABLE for f in findings)
    assert all("api_capabilities" in f["reason"] for f in findings)
    assert result["global_chassis_report"]["total_not_applicable"] == 1
    assert result["partition_reports"][0]["total_not_applicable"] == 1


async def test_forbidden_resource_marks_all_its_rules_na_and_continues(audit_setup):
    service, repository, fetcher, connection = audit_setup
    rules = [
        HardeningFactory.build_rule(
            scope=RuleScope.GLOBAL, target_entity=entity,
            rule_spec={"checks": [
                {"field": "hostname", "operator": "equals", "value": "test"}
            ]},
        )
        for entity in ("system/global", "system/global", "system/ha")
    ]
    repository.get_all_active_rules.return_value = rules
    connection = connection.model_copy(update={
        "api_capabilities": FortinetSyntaxProvider().get_api_capabilities("7.2.8")
    })
    fetcher.fetch_endpoints_data.side_effect = [
        IntegrationHTTPError(403, "permission denied"),
        {"system/ha": {"results": {"hostname": "test"}}},
    ]
    result = await service.execute_full_device_audit(
        device_id=uuid4(),
        execution_type=ExecutionType.FULL_STANDARD,
        connection_config=connection,
        partition_targets=[(uuid4(), "root")],
    )
    findings = repository.build_audit_report.await_args.kwargs["findings_data"]
    denied = [f for f in findings if f["status"] is FindingStatus.NOT_APPLICABLE]
    assert len(denied) == 2
    assert all("token" in f["reason"] and "403" in f["reason"] for f in denied)
    assert result["global_chassis_report"]["total_passed"] == 1
    assert result["global_chassis_report"]["total_not_applicable"] == 2
    assert fetcher.fetch_endpoints_data.await_count == 2


@pytest.mark.parametrize("has_disk,expected_passed", [(True, 1), (False, 0), (None, 0)])
async def test_live_hardware_compatibility_uses_observed_disk_not_serial(
    audit_setup, has_disk, expected_passed
):
    service, repository, fetcher, connection = audit_setup
    connection.serial_number = "FG100FTK22000456"
    connection.has_disk = has_disk
    connection.has_vdom_enabled = False
    repository.get_all_active_rules.return_value = [
        HardeningFactory.build_rule(
            scope=RuleScope.GLOBAL,
            target_entity="log.disk/setting",
            compatibility={"required_capabilities": ["has_local_disk"]},
            rule_spec={"checks": [
                {"field": "status", "operator": "equals", "value": "enable"}
            ]},
        )
    ]
    fetcher.fetch_endpoints_data.return_value = {
        "log.disk/setting": {"results": {"status": "enable"}}
    }

    result = await service.execute_full_device_audit(
        device_id=uuid4(),
        execution_type=ExecutionType.FULL_STANDARD,
        connection_config=connection,
        partition_targets=[],
    )

    report = result["global_chassis_report"]
    assert report["total_passed"] == expected_passed
    assert report["total_not_applicable"] == 1 - expected_passed


async def test_audit_connection_keeps_reported_hardware_capabilities():
    from app.devices.schemas import DeviceConnectionData
    from app.hardening.dependencies import resolve_device_audit_connection

    device_id = uuid4()
    connection = DeviceConnectionData(
        device_id=device_id,
        host="192.0.2.1",
        port=443,
        decrypted_token="test-token",
        has_disk=False,
        max_vdoms=10,
        has_dedicated_mgmt=True,
    )
    devices_api = SimpleNamespace(
        get_connection_data=AsyncMock(return_value=connection)
    )

    config = await resolve_device_audit_connection(
        device_id=device_id, devices_api=devices_api
    )

    assert config.has_disk is False
    assert config.max_vdoms == 10
    assert config.has_dedicated_mgmt is True


async def test_full_audit_builds_single_volatile_master_report_with_consolidated_metrics(audit_setup):
    service, repository, _, connection = audit_setup
    device_id = uuid4()
    partitions = [(uuid4(), "root"), (uuid4(), "CONTABLE")]

    result = await service.execute_full_device_audit(
        device_id=device_id,
        execution_type=ExecutionType.FULL_STANDARD,
        connection_config=connection,
        partition_targets=partitions,
    )

    repository.build_audit_report.assert_awaited_once()
    repository.save_audit_report.assert_not_awaited()
    saved = repository.build_audit_report.await_args.kwargs
    assert saved["device_id"] == device_id
    assert saved["partition_id"] is None
    assert (saved["total_passed"], saved["total_partial"], saved["total_failed"]) == (1, 2, 0)
    assert saved["score"] == pytest.approx(66.67)
    assert result["overall_score"] == saved["score"]
    assert [f["partition_id"] for f in saved["findings_data"]] == [
        None, partitions[0][0], partitions[1][0]
    ]
    assert [f["partition_name"] for f in saved["findings_data"]] == [None, "root", "CONTABLE"]
    assert {report["report_id"] for report in result["partition_reports"]} == {result["id"]}
    assert result["global_chassis_report"]["id"] == result["id"]


async def test_partial_finding_survives_report_construction_and_serialization():
    rule = HardeningFactory.build_rule(scope=RuleScope.GLOBAL)
    report = await HardeningRepository(SimpleNamespace()).build_audit_report(
        execution_type=ExecutionType.FULL_STANDARD,
        score=87.5,
        total_passed=0,
        total_partial=1,
        total_failed=0,
        total_not_applicable=0,
        findings_data=[{
            "rule_id": rule.id, "status": FindingStatus.PARTIAL,
            "compliance_score": 87.5, "severity": rule.default_severity,
        }],
        rules=[rule],
    )
    serialized = AuditReportResponse.model_validate(report).model_dump(mode="json")
    assert serialized["total_partial"] == 1
    assert serialized["findings"][0]["status"] == "PARTIAL"
    assert serialized["findings"][0]["compliance_score"] == 87.5


@pytest.mark.parametrize("indexed", [False, True])
async def test_full_audit_isolates_interfaces_returned_by_global_table(audit_setup, indexed):
    service, repository, fetcher, connection = audit_setup
    repository.get_all_active_rules.return_value = [
        HardeningFactory.build_rule(
            scope=RuleScope.VDOM,
            target_entity="system/interface",
            rule_spec={
                "checks": [{
                    "field": "allowaccess",
                    "operator": "not_contains_any",
                    "value": ["http", "https"],
                }],
            },
        )
    ]
    records = [
        {"name": "root-safe", "vdom": "root", "allowaccess": "ssh"},
        {"name": "contable-unsafe", "vdom": "CONTABLE", "allowaccess": "https"},
        {"name": "other-unsafe", "vdom": "LEGALES", "allowaccess": "http"},
    ]
    payload = {"results": {item["name"]: item for item in records} if indexed else records}
    fetcher.fetch_endpoints_data.return_value = {"system/interface": payload}

    report = await service.execute_full_device_audit(
        device_id=uuid4(),
        execution_type=ExecutionType.FULL_STANDARD,
        connection_config=connection,
        partition_targets=[(uuid4(), "root"), (uuid4(), "CONTABLE")],
    )

    root, contable = report["partition_reports"]
    assert root["total_passed"] == 1
    assert contable["total_failed"] == 1
    assert "contable-unsafe" in contable["findings"][0]["details"]["evidence_summary"]
    assert "other-unsafe" not in contable["findings"][0]["details"]["evidence_summary"]
    assert len(payload["results"]) == 3
    assert fetcher.fetch_endpoints_data.await_args_list[0].kwargs["endpoint_targets"] == {
        "system/interface": "root"
    }
    assert fetcher.fetch_endpoints_data.await_count == 2


async def test_raw_dump_is_isolated_before_partition_evaluation(audit_setup):
    service, repository, _, connection = audit_setup
    repository.get_all_active_rules.return_value = [
        HardeningFactory.build_rule(
            scope=RuleScope.VDOM,
            target_entity="system/interface",
            rule_spec={
                "checks": [{
                    "field": "allowaccess", "operator": "not_contains_any",
                    "value": ["http", "https"],
                }],
            },
        )
    ]
    report = await service.execute_partition_audit(
        partition_id=uuid4(),
        execution_type=ExecutionType.FULL_STANDARD,
        connection_config=connection,
        parent_device_id=uuid4(),
        partition_name="root",
        raw_config={"system/interface": {"results": [
            {"name": "safe", "vdom": "root", "allowaccess": ""},
            {"name": "foreign", "vdom": "CONTABLE", "allowaccess": "https"},
        ]}},
    )

    assert report.total_passed == 1
    assert report.total_failed == 0


@pytest.mark.parametrize("upstream_status", [401, 424, 500])
async def test_full_audit_does_not_hide_partition_collection_errors(audit_setup, upstream_status):
    service, repository, fetcher, connection = audit_setup
    fetcher.fetch_endpoints_data.side_effect = [
        {"system/global": {"results": {"hostname": "test"}}},
        IntegrationHTTPError(upstream_status, "collection failed"),
    ]

    with pytest.raises(HardeningException) as error:
        await service.execute_full_device_audit(
            device_id=uuid4(),
            execution_type=ExecutionType.FULL_STANDARD,
            connection_config=connection,
            partition_targets=[(uuid4(), "CONTABLE")],
        )

    repository.save_audit_report.assert_not_awaited()
    assert error.value.status_code == 502
    assert error.value.details["vdom"] == "CONTABLE"
    assert error.value.details["upstream_status"] == upstream_status


async def test_full_audit_rejects_missing_vdom_targets(audit_setup):
    service, repository, _, connection = audit_setup

    with pytest.raises(InvalidExecutionPayloadException, match="VDOM"):
        await service.execute_full_device_audit(
            device_id=uuid4(),
            execution_type=ExecutionType.FULL_STANDARD,
            connection_config=connection,
            partition_targets=[],
        )

    repository.save_audit_report.assert_not_awaited()


async def test_vdom_only_profile_does_not_average_empty_global_scope(audit_setup):
    service, repository, _, connection = audit_setup
    repository.get_all_active_rules.return_value = [
        repository.get_all_active_rules.return_value[1]
    ]

    result = await service.execute_full_device_audit(
        device_id=uuid4(),
        execution_type=ExecutionType.FULL_STANDARD,
        connection_config=connection,
        partition_targets=[(uuid4(), "root")],
    )

    assert result["global_chassis_report"]["findings"] == []
    assert result["partition_reports"][0]["score"] == 50.0
    assert result["overall_score"] == 50.0


@pytest.mark.parametrize("upstream_status", [401, 403])
@pytest.mark.parametrize("full_device", [False, True])
async def test_upstream_401_aborts_but_403_persists_permission_findings(
    audit_setup, monkeypatch, upstream_status, full_device
):
    service, repository, fetcher, connection = audit_setup
    device_id, partition_id = uuid4(), uuid4()
    failure = IntegrationHTTPError(upstream_status, "permission denied")
    fetcher.fetch_endpoints_data.side_effect = (
        [{"system/global": {"results": {"hostname": "test"}}}, failure]
        if full_device else failure
    )
    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user,
        lambda: AuthenticatedUser(
            id=uuid4(), email="auditor@example.com", permissions={"hardening:execute"}
        ),
    )
    monkeypatch.setitem(app.dependency_overrides, get_hardening_service, lambda: service)
    monkeypatch.setitem(
        app.dependency_overrides,
        resolve_authorized_partition_target,
        lambda: (connection, device_id, "root"),
    )
    monkeypatch.setitem(
        app.dependency_overrides,
        resolve_authorized_full_device_targets,
        lambda: (connection, [(partition_id, "root")]),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        response = await client.post(
            "/api/v1/hardening/audit/device/full"
            if full_device else "/api/v1/hardening/audit/partition",
            json={"device_id": str(device_id)}
            if full_device else {"partition_id": str(partition_id)},
        )

    if upstream_status == 403:
        assert response.status_code == 200, response.text
        repository.save_audit_report.assert_not_awaited()
        saved = repository.build_audit_report.await_args.kwargs
        assert saved["total_not_applicable"] == 1
        denied = [f for f in saved["findings_data"] if f["status"] is FindingStatus.NOT_APPLICABLE]
        assert len(denied) == 1
        assert denied[0]["partition_name"] == "root"
        assert "token" in denied[0]["reason"]
        return
    assert response.status_code == 502, response.text
    error = response.json()["error"]
    assert error["code"] == "AUDIT_COLLECTION_FAILED"
    assert error["details"] == {"vdom": "root", "upstream_status": upstream_status}


@respx.mock
async def test_http_403_from_real_fetcher_becomes_partition_permission_finding(
    audit_setup, monkeypatch
):
    service, repository, _, connection = audit_setup
    fetcher = FortinetConfigFetcher()
    service.live_service.fetcher = fetcher
    def reject_catalog(*_args, **_kwargs):
        raise AssertionError("Live evaluation must not resolve the catalog")

    monkeypatch.setattr(fetcher.provider, "resolve_endpoint", reject_catalog)
    monkeypatch.setattr(service.live_service.syntax_provider, "get_entity_scope_context", reject_catalog)
    global_route = respx.get(
        "https://192.0.2.1:443/api/v2/cmdb/system/global"
    ).mock(return_value=httpx.Response(200, json={"results": {"hostname": "test"}}))
    denied_route = respx.get(
        "https://192.0.2.1:443/api/v2/cmdb/vpn.ssl/settings"
    ).mock(return_value=httpx.Response(403, text="permission denied"))

    await service.execute_full_device_audit(
        device_id=uuid4(), execution_type=ExecutionType.FULL_STANDARD,
        connection_config=connection, partition_targets=[(uuid4(), "CONTABLE")],
    )
    assert global_route.call_count == denied_route.call_count == 1
    saved = repository.build_audit_report.await_args.kwargs
    assert saved["total_passed"] == 1
    assert saved["total_not_applicable"] == 1
    denied = next(f for f in saved["findings_data"] if f["status"] is FindingStatus.NOT_APPLICABLE)
    assert denied["partition_name"] == "CONTABLE"
    assert "permisos de lectura" in denied["reason"]
    assert "vpn/ssl/settings" in denied["reason"]
    assert all("action" not in call.request.url.params for call in respx.calls)
