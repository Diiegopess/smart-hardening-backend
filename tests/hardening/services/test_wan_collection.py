from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.hardening.exceptions import AuditCollectionException
from app.hardening.schemas import AuditConnectionConfig
from app.hardening.services.live_audit_service import LiveAuditService
from app.infrastructure.integrations.exceptions import IntegrationHTTPError
from app.infrastructure.integrations.fortinet.normalizers.network_normalizer import FortinetNetworkNormalizer
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider


def build_service(routes, *, sdwan=None, denied=None, missing_capability=None):
    interfaces = [{"name": "wan1", "role": "wan"}, {"name": "port3", "vdom": "SALES"}]
    payloads = {
        "network/wan_interface": {"results": interfaces},
        "router/static": {"results": routes},
        "system/sdwan": {"results": sdwan or {}},
    }

    async def fetch(**kwargs):
        entity = next(iter(kwargs["endpoint_targets"]))
        assert kwargs["endpoint_targets"][entity] == "SALES"
        assert entity in kwargs["api_capabilities"]
        if entity == denied:
            raise IntegrationHTTPError(status_code=403, message="denied")
        return {entity: payloads[entity]}

    service = LiveAuditService(
        repository=MagicMock(), rule_resolver=MagicMock(), pipeline=MagicMock(),
        fetcher=SimpleNamespace(fetch_endpoints_data=AsyncMock(side_effect=fetch)),
        syntax_provider=FortinetSyntaxProvider(),
        network_normalizer=FortinetNetworkNormalizer(),
    )
    capabilities = FortinetSyntaxProvider().get_api_capabilities("7.2")
    if missing_capability:
        capabilities.pop(missing_capability)
    config = AuditConnectionConfig(
        host="192.0.2.1", port=443, token="test-token", fortios_version="7.2",
        vdom="SALES", has_vdom_enabled=True, api_capabilities=capabilities,
    )
    return service, config


@pytest.mark.unit
@pytest.mark.asyncio
async def test_live_audit_fetches_route_dependency_and_uses_same_detection_as_backup():
    service, config = build_service([{"device": "port3"}])
    rule = SimpleNamespace(target_entity="network/wan_interface")
    service.rule_resolver.filter_for_device.return_value = ([rule], [])
    service.pipeline.run.return_value = SimpleNamespace(all_findings=[])
    await service._evaluate_scope(
        [rule], config, False, "SALES", raw_config=None, partition_id=None,
    )
    parsed = service.pipeline.run.call_args.kwargs["parsed_config"]
    assert [item["name"] for item in parsed["network/wan_interface"]["results"]] == ["port3"]
    assert service.fetcher.fetch_endpoints_data.await_count == 2


@pytest.mark.unit
@pytest.mark.asyncio
async def test_live_audit_collects_sdwan_only_when_default_route_requires_it():
    service, config = build_service(
        [{"sdwan-zone": "ISP"}],
        sdwan={"status": "enable", "members": [{"interface": "port3", "zone": "ISP"}]},
    )
    parsed, forbidden = await service._fetch_config(
        config, [SimpleNamespace(target_entity="network/wan_interface")], False, "SALES",
    )
    assert not forbidden
    assert "system/sdwan" in parsed
    assert service.fetcher.fetch_endpoints_data.await_count == 3


@pytest.mark.unit
@pytest.mark.asyncio
async def test_live_wan_detection_respects_route_status_alias():
    service, config = build_service([{"sdwan-zone": "ISP", "state": "disable"}])
    parsed, forbidden = await service._fetch_config(
        config, [SimpleNamespace(target_entity="network/wan_interface")], False, "SALES",
    )
    assert not forbidden
    assert "system/sdwan" not in parsed
    assert service.fetcher.fetch_endpoints_data.await_count == 2


@pytest.mark.unit
@pytest.mark.asyncio
async def test_live_wan_detection_applies_sdwan_firmware_default():
    service, config = build_service(
        [{"sdwan-zone": "ISP"}], sdwan={"members": [{"interface": "port3", "zone": "ISP"}]},
    )
    rule = SimpleNamespace(target_entity="network/wan_interface")
    service.rule_resolver.filter_for_device.return_value = ([rule], [])
    service.rule_resolver.not_applicable.return_value = {"reason": "unavailable"}
    service.pipeline.run.return_value = SimpleNamespace(all_findings=[])
    await service._evaluate_scope([rule], config, False, "SALES", None, None)
    parsed = service.pipeline.run.call_args.kwargs["parsed_config"]
    assert parsed["network/wan_interface"]["results"] == []
    assert parsed["network/wan_interface"]["unavailable_reason"]


@pytest.mark.unit
def test_wan_detection_preserves_raw_fields_for_default_provenance():
    from app.hardening.engine.entity_records import FieldResolver
    from app.hardening.engine.evaluator import HardeningEvaluator

    service, config = build_service([])
    sections = service.syntax_provider._entity_sections
    sections["network/wan_interface"]["defaults"] = [
        {"version_constraint": "*", "values": {"status": "enable"}}
    ]
    raw = {
        "network/wan_interface": {"results": [
            {"interface": "wan1", "role": "wan", "vdom": "SALES"},
        ]},
        "router/static": {"results": [{"device": "wan1"}]},
    }
    dump = service._prepare_dump(raw, config, False, "SALES", False)
    record = dump["network/wan_interface"]["results"][0]
    assert "status" not in record
    assert record["interface"] == "wan1"
    rule = {
        "id": "WAN", "entity": "network/wan_interface",
        "checks": [{"field": "status", "operator": "equals", "value": "enable"}],
    }
    result = HardeningEvaluator(field_resolver=FieldResolver(sections_profile=sections)).evaluate_rules(
        [rule], dump, "7.2", "SALES"
    )
    assert result.findings[0]["status"].value == "PASSED"
    assert result.findings[0]["defaulted_fields"] == {"network/wan_interface.status": "enable"}


@pytest.mark.unit
def test_wan_detection_restores_the_selected_record_when_names_repeat():
    service, config = build_service([])
    raw = {
        "network/wan_interface": {"results": [
            {"name": "wan1", "vdom": "SALES", "state": "down"},
            {"name": "wan1", "vdom": "SALES", "state": "up"},
        ]},
        "router/static": {"results": [{"device": "wan1"}]},
    }
    dump = service._prepare_dump(raw, config, False, "SALES", False)
    assert dump["network/wan_interface"]["results"][0]["state"] == "up"


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize("dependency", ["router/static", "system/sdwan"])
@pytest.mark.parametrize("failure", ["denied", "missing_capability"])
async def test_unavailable_dependency_prevents_successful_wan_evaluation(dependency, failure):
    service, config = build_service(
        [{"sdwan-zone": "ISP"}], **{failure: dependency},
    )
    rule = SimpleNamespace(target_entity="network/wan_interface")
    service.rule_resolver.filter_for_device.return_value = ([rule], [])
    service.rule_resolver.not_applicable.return_value = {"reason": "unavailable"}
    service.pipeline.run.return_value = SimpleNamespace(all_findings=[])
    await service._evaluate_scope([rule], config, False, "SALES", None, None)
    assert service.pipeline.run.call_args.kwargs["applicable_rules"] == []
    reason = service.rule_resolver.not_applicable.call_args.args[1]
    assert dependency in reason
    assert ("403" if failure == "denied" else "Sincronice") in reason


@pytest.mark.unit
@pytest.mark.asyncio
async def test_missing_routing_response_is_collection_error_not_heuristic_success():
    service, config = build_service([])
    service.fetcher.fetch_endpoints_data.side_effect = None
    service.fetcher.fetch_endpoints_data.return_value = {
        "network/wan_interface": {"results": [{"name": "wan1", "role": "wan"}]},
    }
    with pytest.raises(AuditCollectionException):
        await service._fetch_config(
            config, [SimpleNamespace(target_entity="network/wan_interface")], False, "SALES",
        )


@pytest.mark.unit
@pytest.mark.asyncio
async def test_pre_normalized_raw_config_does_not_lose_route_selected_interfaces():
    service, config = build_service([])
    rule = SimpleNamespace(target_entity="network/wan_interface")
    service.rule_resolver.filter_for_device.return_value = ([rule], [])
    service.pipeline.run.return_value = SimpleNamespace(all_findings=[])
    raw = {"network/wan_interface": {"results": [
        {"name": "port3", "role": "undefined", "detection_method": "default_route"},
    ]}}
    await service._evaluate_scope([rule], config, False, "SALES", raw, None)
    parsed = service.pipeline.run.call_args.kwargs["parsed_config"]
    assert parsed["network/wan_interface"]["results"] == raw["network/wan_interface"]["results"]
    service.fetcher.fetch_endpoints_data.assert_not_awaited()


@pytest.mark.unit
def test_live_wan_detection_excludes_internal_vdom_links():
    service, config = build_service([])
    raw = {
        "network/wan_interface": {"results": [
            {"name": "link", "type": "vdom-link", "vdom": "SALES"},
        ]},
        "router/static": {"results": [{"device": "link"}]},
    }
    parsed = service._prepare_dump(raw, config, False, "SALES", False)
    assert parsed["network/wan_interface"]["results"] == []
    assert parsed["network/wan_interface"]["unavailable_reason"]
