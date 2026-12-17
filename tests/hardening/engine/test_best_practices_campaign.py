import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.hardening.engine.evaluator import HardeningEvaluator
from app.hardening.parsers.fortios_conf_parser import FortiOSConfParser
from app.hardening.schemas import (
    AuditConnectionConfig, BackupAuditResponse, HardeningProfileImportRequest,
    HardeningRuleImportItem,
)
from app.hardening.service import HardeningService
from app.hardening.services.live_audit_service import LiveAuditService
from app.hardening.services.profile_admin_service import ProfileAdminService
from app.infrastructure.integrations.fortinet.normalizers.network_normalizer import FortinetNetworkNormalizer
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider


CAMPAIGN = Path(__file__).resolve().parents[4] / "Campana_Buenas_Practicas.json"


@pytest.fixture
def campaign():
    if not CAMPAIGN.is_file():
        pytest.skip("El catálogo externo de la campaña no está disponible.")
    return HardeningProfileImportRequest.model_validate(
        json.loads(CAMPAIGN.read_text(encoding="utf-8"))
    )


def _rule(campaign, code):
    item = next(rule for rule in campaign.rules if rule.id == code)
    return SimpleNamespace(**ProfileAdminService.build_rule_data(
        item, campaign.standard, campaign.target_platform, campaign.category.value
    ), id=code)


def _finding(campaign, code, payload):
    return HardeningEvaluator().evaluate_rules(
        [_rule(campaign, code)],
        {name: {"results": records} for name, records in payload.items()},
        firmware_version="7.4.0", scope_name="root",
    ).findings[0]


def _items(finding, matched):
    return {
        entry["subject"]: entry["observations"][0]["observed"]
        for entry in finding["details"]["evidence"] if entry["matched"] is matched
    }


def test_campaign_import_and_duplicate_addresses_across_equivalent_representations(campaign):
    finding = _finding(campaign, "BP-FGT-001", {
        "firewall/address": [
            {"name": "network", "subnet": ["192.0.2.1", "255.255.255.0"]},
            {"name": "range", "type": "iprange", "start-ip": "192.0.2.0", "end-ip": "192.0.2.255"},
            {"name": "different", "subnet": "192.0.3.0/24"},
            {"name": "fqdn", "type": "fqdn", "fqdn": "example.test"},
        ],
    })
    assert set(_items(finding, False)) == {"network", "range"}
    assert "range" in _items(finding, False)["network"]
    assert set(_items(finding, True)) == {"different"}


def test_duplicate_services_compare_protocol_ports_and_source_ranges(campaign):
    finding = _finding(campaign, "BP-FGT-002", {
        "firewall/service/custom": [
            {"name": "a", "tcp-portrange": "80-81 443"},
            {"name": "b", "tcp-portrange": "443 80 81"},
            {"name": "source-restricted", "tcp-portrange": "80-81:1024-65535 443"},
            {"name": "udp", "udp-portrange": "80-81 443"},
            {"name": "application-specific", "tcp-portrange": "80-81 443",
             "app-service-type": "app-id", "application": [1234]},
        ],
    })
    assert set(_items(finding, False)) == {"a", "b"}
    assert set(_items(finding, True)) == {"source-restricted", "udp", "application-specific"}


def test_policy_services_resolve_nested_groups_ranges_and_unknowns(campaign):
    data = {
        "firewall/policy": [
            {"policyid": 1, "service": [{"name": "parent"}]},
            {"policyid": 2, "service": ["HTTPS"]},
            {"policyid": 3, "service": ["missing"]},
            {"policyid": 4, "service": ["ALL"]},
            {"policyid": 5, "service": ["ip-any"]},
        ],
        "firewall/service/custom": [
            {"name": "WEB", "tcp-portrange": "79-81"},
            {"name": "HTTPS", "tcp-portrange": "443"},
            {"name": "ip-any", "protocol": "IP"},
        ],
        "firewall/service/group": [
            {"name": "parent", "member": ["child"]},
            {"name": "child", "member": [{"name": "WEB"}]},
        ],
    }
    unsafe = _finding(campaign, "BP-FGT-003", data)
    assert set(_items(unsafe, False)) == {"1", "3", "4", "5"}
    assert "tcp-portrange: Puertos prohibidos: [80]" in _items(unsafe, False)["1"]
    assert "no resolubles" in _items(unsafe, False)["3"]
    assert set(_items(unsafe, True)) == {"2"}
    wildcard = _finding(campaign, "BP-FGT-004", data)
    assert set(_items(wildcard, False)) == {"3", "4"}
    assert "no resolubles" in _items(wildcard, False)["3"]


@pytest.mark.parametrize(("interface", "matched"), [
    (["wan1"], True), (["internet-zone"], True), (["lan"], False),
    (["wan1", "lan"], False), (["any"], False), (["unknown"], False),
])
def test_destination_wildcard_exempts_only_exclusively_wan(campaign, interface, matched):
    finding = _finding(campaign, "BP-FGT-005", {
        "firewall/policy": [{"policyid": 7, "dstaddr": ["all"], "dstintf": interface}],
        "firewall/address": [],
        "firewall/addrgrp": [],
        "network/wan_interface": [{"name": "wan1"}],
        "system/zone": [{"name": "internet-zone", "interface": [{"name": "wan1"}]}],
        "system/sdwan": {},
    })
    assert list(_items(finding, matched)) == ["7"]


def test_references_include_nested_groups_and_disabled_policies(campaign):
    data = {
        "firewall/address": [{"name": "used"}, {"name": "unused"}],
        "firewall/addrgrp": [
            {"name": "outer", "member": ["inner"]},
            {"name": "inner", "member": ["used"]},
        ],
        "firewall/service/custom": [
            {"name": "used-service", "tcp-portrange": "443"},
            {"name": "unused-service", "tcp-portrange": "22"},
        ],
        "firewall/service/group": [{"name": "service-group", "member": ["used-service"]}],
        "firewall/policy": [{"policyid": 1, "status": "disable", "srcaddr": ["outer"],
                             "dstaddr": ["all"], "service": ["service-group"]}],
    }
    address = _finding(campaign, "BP-FGT-006", data)
    service = _finding(campaign, "BP-FGT-007", data)
    assert set(_items(address, True)) == {"used"}
    assert set(_items(address, False)) == {"unused"}
    assert set(_items(service, True)) == {"used-service"}
    assert set(_items(service, False)) == {"unused-service"}


def test_cycles_and_missing_dependencies_do_not_produce_success(campaign):
    data = {
        "firewall/address": [{"name": "address"}],
        "firewall/addrgrp": [{"name": "a", "member": ["b"]}, {"name": "b", "member": ["a"]}],
        "firewall/policy": [{"policyid": 1, "srcaddr": ["a"]}],
    }
    finding = _finding(campaign, "BP-FGT-006", data)
    assert "ciclo" in _items(finding, False)["address"]
    del data["firewall/addrgrp"]
    assert _finding(campaign, "BP-FGT-006", data)["status"].value == "NOT_APPLICABLE"


def test_nested_wildcard_and_unresolved_destination(campaign):
    data = {
        "firewall/address": [],
        "firewall/addrgrp": [{"name": "nested", "member": [{"name": "ALL"}]}],
        "network/wan_interface": [{"name": "wan1"}],
        "system/zone": [],
        "system/sdwan": {},
        "firewall/policy": [
            {"policyid": 1, "dstaddr": ["nested"], "dstintf": ["lan"]},
            {"policyid": 2, "dstaddr": ["missing"], "dstintf": ["lan"]},
        ],
    }
    failures = _items(_finding(campaign, "BP-FGT-005", data), False)
    assert "Valores prohibidos: ALL" in failures["1"]
    assert "no resolubles" in failures["2"]


def test_sdwan_zone_is_exempt_only_when_every_member_is_wan(campaign):
    data = {
        "firewall/address": [],
        "firewall/addrgrp": [],
        "network/wan_interface": [{"name": "wan1"}],
        "system/zone": [],
        "system/sdwan": {"status": "enable", "members": [
            {"interface": "wan1", "zone": "ISP"},
        ]},
        "firewall/policy": [{"policyid": 1, "dstaddr": ["all"], "dstintf": ["ISP"]}],
    }
    assert "1" in _items(_finding(campaign, "BP-FGT-005", data), True)
    data["system/sdwan"]["members"].append({"interface": "lan", "zone": "ISP"})
    assert "1" in _items(_finding(campaign, "BP-FGT-005", data), False)


def test_operator_requires_valid_dependencies_and_port_configuration(campaign):
    item = next(rule for rule in campaign.rules if rule.id == "BP-FGT-003").model_dump()
    del item["checks"][0]["value"]["target"]
    with pytest.raises(ValueError, match="target"):
        HardeningRuleImportItem.model_validate(item)
    item = next(rule for rule in campaign.rules if rule.id == "BP-FGT-003").model_dump()
    cases = item["checks"][0]["value"]["check"]["value"]
    cases[2]["then"]["checks"][1]["value"] = ["80"]
    with pytest.raises(ValueError, match="Puertos inválidos"):
        HardeningRuleImportItem.model_validate(item)


def test_backup_extraction_and_persisted_rule_evaluation(campaign):
    raw = """#config-version=FGT60F-7.4.12-FW-build2902-250101:opmode=0:vdom=0:user=admin
config firewall address
    edit "first"
        set subnet 192.0.2.1 255.255.255.255
    next
    edit "second"
        set subnet 192.0.2.1 255.255.255.255
    next
end
config firewall service custom
    edit "web"
        set tcp-portrange 80
    next
end
config firewall service group
    edit "web-group"
        set member "web"
    next
end
config firewall policy
    edit 1
        set srcaddr "first"
        set dstaddr "all"
        set service "web-group"
    next
end
"""
    rules = [_rule(campaign, code) for code in ("BP-FGT-001", "BP-FGT-003", "BP-FGT-006")]
    dump = FortiOSConfParser().parse(raw, rules=rules).cmdb_dump
    result = HardeningEvaluator().evaluate_rules(rules, dump, "7.4.0", "root")
    by_code = {finding["rule_code"]: finding for finding in result.findings}
    assert set(_items(by_code["BP-FGT-001"], False)) == {"first", "second"}
    assert "tcp-portrange: Puertos prohibidos: [80]" in _items(by_code["BP-FGT-003"], False)["1"]
    assert set(_items(by_code["BP-FGT-006"], True)) == {"first"}
    assert set(_items(by_code["BP-FGT-006"], False)) == {"second"}


def test_live_capabilities_use_fortios_service_endpoints():
    capabilities = FortinetSyntaxProvider().get_api_capabilities("7.4")
    assert capabilities["firewall/service/custom"]["endpoint"] == "cmdb/firewall.service/custom"
    assert capabilities["firewall/service/group"]["endpoint"] == "cmdb/firewall.service/group"


@pytest.mark.asyncio
async def test_live_collection_resolves_wan_dependency_for_policy_rule(campaign):
    provider = FortinetSyntaxProvider()
    capabilities = provider.get_api_capabilities("7.4")
    payloads = {
        "firewall/policy": [{"policyid": 1, "dstaddr": [{"name": "all"}],
                             "dstintf": [{"name": "wan1"}]}],
        "firewall/address": [],
        "firewall/addrgrp": [],
        "network/wan_interface": [{"name": "wan1", "vdom": "root"}],
        "system/zone": [],
        "system/sdwan": {},
        "router/static": [{"device": "wan1"}],
    }

    async def fetch(**kwargs):
        entity = next(iter(kwargs["endpoint_targets"]))
        return {entity: {"results": payloads[entity]}}

    service = LiveAuditService(
        repository=MagicMock(), rule_resolver=MagicMock(), pipeline=MagicMock(),
        fetcher=SimpleNamespace(fetch_endpoints_data=AsyncMock(side_effect=fetch)),
        syntax_provider=provider, network_normalizer=FortinetNetworkNormalizer(),
    )
    config = AuditConnectionConfig(
        host="192.0.2.1", port=443, token="test-token", fortios_version="7.4",
        vdom="root", has_vdom_enabled=True, api_capabilities=capabilities,
    )
    rule = _rule(campaign, "BP-FGT-005")
    parsed, forbidden = await service._fetch_config(config, [rule], False, "root")
    assert not forbidden
    dump = service._prepare_dump(parsed, config, False, "root", False)
    finding = HardeningEvaluator().evaluate_rules([rule], dump, "7.4.0", "root").findings[0]
    assert "1" in _items(finding, True)


def test_backup_keeps_duplicate_comparisons_within_each_vdom(campaign):
    raw = """#config-version=FGT60F-7.4.12-FW-build2902-250101:opmode=0:vdom=1:user=admin
config vdom
    edit "root"
        config firewall address
            edit "root-address"
                set subnet 192.0.2.1 255.255.255.255
            next
        end
    next
    edit "other"
        config firewall address
            edit "other-address"
                set subnet 192.0.2.1 255.255.255.255
            next
        end
    next
end
"""
    rule = _rule(campaign, "BP-FGT-001")
    parsed = FortiOSConfParser().parse(raw, rules=[rule], target_vdom="root")
    finding = HardeningEvaluator().evaluate_rules([rule], parsed.cmdb_dump, "7.4.0", "root").findings[0]
    assert set(_items(finding, True)) == {"root-address"}


@pytest.mark.parametrize(("second_name", "duplicate_subnet", "status"), [
    ("prueba", False, "PASSED"),
    ("prueba", True, "FAILED"),
    ("PRUEBA", False, "NOT_APPLICABLE"),
])
def test_backup_address_identities_and_signatures(campaign, second_name, duplicate_subnet, status):
    subnet = "192.0.2.1" if duplicate_subnet else "192.0.2.2"
    raw = f"""#config-version=FGT60F-7.4.12-FW-build2902-250101:opmode=0:vdom=0:user=admin
config firewall address
    edit "PRUEBA"
        set subnet 192.0.2.1 255.255.255.255
    next
    edit "{second_name}"
        set subnet {subnet} 255.255.255.255
    next
end
config firewall policy
    edit 1
        set service "HTTPS"
    next
end
config firewall service custom
    edit "HTTPS"
        set tcp-portrange 443
    next
end
config firewall service group
end
"""
    rules = [_rule(campaign, code) for code in ("BP-FGT-001", "BP-FGT-004")]
    dump = FortiOSConfParser().parse(raw, rules=rules).cmdb_dump
    findings = HardeningEvaluator().evaluate_rules(rules, dump, "7.4.0", "root").findings

    by_code = {finding["rule_code"]: finding for finding in findings}
    addresses = by_code["BP-FGT-001"]
    assert addresses["status"].value == status
    if status == "NOT_APPLICABLE":
        assert "Identificador duplicado" in addresses["details"]["evidence_summary"]
    else:
        assert set(_items(addresses, not duplicate_subnet)) == {"PRUEBA", "prueba"}
        if duplicate_subnet:
            assert "Duplicados:" in _items(addresses, False)["PRUEBA"]
    assert by_code["BP-FGT-004"]["status"].value == "PASSED"


def test_case_distinct_address_references_and_nested_groups(campaign):
    payload = {
        "firewall/policy": [{"policyid": 1, "srcaddr": ["outer"], "dstaddr": ["PRUEBA"], "dstintf": ["lan"]}],
        "firewall/address": [{"name": "PRUEBA"}, {"name": "prueba"}, {"name": "Prueba"}],
        "firewall/addrgrp": [{"name": "outer", "member": ["inner"]}, {"name": "inner", "member": ["prueba"]}],
        "network/wan_interface": [], "system/zone": [], "system/sdwan": {},
    }
    finding = _finding(campaign, "BP-FGT-006", payload)
    assert set(_items(finding, True)) == {"PRUEBA", "prueba"}
    assert set(_items(finding, False)) == {"Prueba"}
    assert _finding(campaign, "BP-FGT-005", payload)["status"].value == "PASSED"
    payload["firewall/policy"][0]["dstaddr"] = ["pRuEbA"]
    assert "no resolubles" in _items(_finding(campaign, "BP-FGT-005", payload), False)["1"]


def test_case_distinct_service_references_resolve_correct_definition(campaign):
    payload = {
        "firewall/policy": [
            {"policyid": 1, "service": ["outer"]},
            {"policyid": 2, "service": ["WEB"]},
            {"policyid": 3, "service": ["Web"]},
        ],
        "firewall/service/custom": [
            {"name": "web", "tcp-portrange": "443"},
            {"name": "WEB", "tcp-portrange": "80"},
        ],
        "firewall/service/group": [{"name": "outer", "member": ["inner"]}, {"name": "inner", "member": ["web"]}],
    }
    finding = _finding(campaign, "BP-FGT-003", payload)
    assert set(_items(finding, True)) == {"1"}
    assert set(_items(finding, False)) == {"2", "3"}
    assert "Puertos prohibidos" in _items(finding, False)["2"]
    assert "no resolubles" in _items(finding, False)["3"]
    references = _finding(campaign, "BP-FGT-007", {
        **payload, "firewall/policy": [{"policyid": 1, "service": ["outer"]}],
    })
    assert set(_items(references, True)) == {"web"}
    assert set(_items(references, False)) == {"WEB"}


@pytest.mark.parametrize("wildcard", ["all", "ALL", "aLl", "any", "ANY", "aNy"])
def test_wildcards_are_case_insensitive_inside_groups(campaign, wildcard):
    payload = {
        "firewall/policy": [{"policyid": 1, "service": ["group"]}],
        "firewall/service/custom": [],
        "firewall/service/group": [{"name": "group", "member": [wildcard]}],
    }
    for code in ("BP-FGT-003", "BP-FGT-004"):
        assert "Valores prohibidos" in _items(_finding(campaign, code, payload), False)["1"]


def test_identical_reference_targets_mark_control_indeterminate(campaign):
    finding = _finding(campaign, "BP-FGT-005", {
        "firewall/policy": [{"policyid": 1, "dstaddr": ["PRUEBA"], "dstintf": ["lan"]}],
        "firewall/address": [{"name": "PRUEBA"}, {"name": "PRUEBA"}],
        "firewall/addrgrp": [],
        "network/wan_interface": [],
        "system/zone": [],
        "system/sdwan": {},
    })
    assert finding["status"].value == "NOT_APPLICABLE"
    assert "Identificador duplicado" in finding["details"]["evidence_summary"]


@pytest.mark.asyncio
async def test_full_backup_evaluates_case_distinct_names_per_vdom(campaign):
    raw = """#config-version=FGT60F-7.4.12-FW-build2902-250101:opmode=0:vdom=1:user=admin
config vdom
    edit "root"
        config firewall address
            edit "PRUEBA"
                set subnet 192.0.2.1 255.255.255.255
            next
            edit "prueba"
                set subnet 192.0.2.2 255.255.255.255
            next
        end
    next
    edit "other"
        config firewall address
            edit "PRUEBA"
                set subnet 192.0.2.3 255.255.255.255
            next
        end
    next
end
"""
    rule = _rule(campaign, "BP-FGT-001")
    rule.id = uuid4()
    repository = SimpleNamespace(get_all_active_rules=AsyncMock(return_value=[rule]))

    result = await HardeningService(repository).evaluate_backup_file(file_content=raw)
    response = BackupAuditResponse.model_validate(result).model_dump(mode="json")
    reports = {report["vdom_name"]: report for report in response["vdom_reports"]}

    assert reports["root"]["findings"][0]["status"] == "PASSED"
    assert set(_items(reports["root"]["findings"][0], True)) == {"PRUEBA", "prueba"}
    assert reports["other"]["findings"][0]["status"] == "PASSED"
    assert response["total_not_applicable"] == 0
    assert response["total_passed"] == 2


def test_backup_wan_detection_is_used_for_generic_destination_control(campaign):
    raw = """#config-version=FGT60F-7.4.12-FW-build2902-250101:opmode=0:vdom=0:user=admin
config system interface
    edit "wan1"
        set role wan
    next
    edit "lan"
        set role lan
    next
end
config router static
    edit 1
        set device "wan1"
    next
end
config firewall policy
    edit 1
        set dstaddr "all"
        set dstintf "wan1"
    next
    edit 2
        set dstaddr "all"
        set dstintf "lan"
    next
end
"""
    rule = _rule(campaign, "BP-FGT-005")
    parsed = FortiOSConfParser().parse(raw, rules=[rule])
    finding = HardeningEvaluator().evaluate_rules([rule], parsed.cmdb_dump, "7.4.0", "root").findings[0]
    assert set(_items(finding, True)) == {"1"}
    assert set(_items(finding, False)) == {"2"}


@pytest.mark.parametrize(("code", "payload", "subject", "reason"), [
    ("BP-FGT-001", {"firewall/address": [
        {"name": "first", "subnet": "192.0.2.1/32"},
        {"name": "second", "subnet": "192.0.2.1/32"},
    ]}, "first", "Duplicados: first, second"),
    ("BP-FGT-002", {"firewall/service/custom": [
        {"name": "first", "tcp-portrange": "80"},
        {"name": "second", "tcp-portrange": "80"},
    ]}, "first", "Duplicados: first, second"),
    ("BP-FGT-003", {
        "firewall/policy": [{"policyid": 1, "service": ["web"]}],
        "firewall/service/custom": [{"name": "web", "tcp-portrange": "80"}],
        "firewall/service/group": [],
    }, "1", "Puertos prohibidos: [80]"),
    ("BP-FGT-004", {
        "firewall/policy": [{"policyid": 1, "service": ["ALL"]}],
        "firewall/service/custom": [], "firewall/service/group": [],
    }, "1", "Valores prohibidos: ALL"),
    ("BP-FGT-005", {
        "firewall/policy": [{"policyid": 1, "dstaddr": ["all"], "dstintf": ["lan"]}],
        "firewall/address": [], "firewall/addrgrp": [],
        "network/wan_interface": [{"name": "wan1"}],
        "system/zone": [], "system/sdwan": {},
    }, "1", "Valores prohibidos: all"),
    ("BP-FGT-006", {
        "firewall/address": [{"name": "unused"}],
        "firewall/policy": [], "firewall/addrgrp": [],
    }, "unused", "Sin referencia"),
    ("BP-FGT-007", {
        "firewall/service/custom": [{"name": "unused", "tcp-portrange": "80"}],
        "firewall/policy": [], "firewall/service/group": [],
    }, "unused", "Sin referencia"),
])
def test_campaign_failed_evidence_identifies_each_subject_and_reason(campaign, code, payload, subject, reason):
    finding = _finding(campaign, code, payload)
    assert finding["status"].value == "FAILED"
    evidence = finding["details"]["evidence_summary"]
    assert subject in evidence
    assert reason in evidence
    assert finding["details"]["finding_translation"] != "En 'root', el control no cumple."


def test_campaign_renders_all_states_and_nonzero_failure(campaign, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "PARTIAL_COMPLIANCE_THRESHOLD", 35)
    evaluate = lambda records: _finding(campaign, "BP-FGT-001", {"firewall/address": records})
    unique = {"name": "unique", "subnet": "192.0.2.100/32"}
    duplicates = [
        {"name": "first", "subnet": "192.0.2.1/32"},
        {"name": "second", "subnet": "192.0.2.1/32"},
    ]
    passed = evaluate([unique])
    assert passed["status"].value == "PASSED"
    assert "duplicad" in passed["details"]["finding_translation"].lower()
    partial = evaluate([unique, {"name": "other", "subnet": "192.0.2.101/32"}, *duplicates])
    assert partial["status"].value == "PARTIAL"
    assert "first: name: Duplicados: first, second" in partial["details"]["evidence_summary"]
    assert "second: name: Duplicados: first, second" in partial["details"]["evidence_summary"]
    failed = evaluate([unique, *duplicates, *[
        {"name": "third", "subnet": "192.0.2.2/32"},
        {"name": "fourth", "subnet": "192.0.2.2/32"},
    ]])
    assert failed["status"].value == "FAILED"
    assert "20" in failed["details"]["finding_translation"]
    evidence = failed["details"]["evidence_summary"]
    for name in ("first", "second"):
        assert f"{name}: name: Duplicados: first, second" in evidence
    for name in ("third", "fourth"):
        assert f"{name}: name: Duplicados: third, fourth" in evidence
    not_applicable = evaluate([])
    assert not_applicable["status"].value == "NOT_APPLICABLE"
    assert "direcciones" in not_applicable["details"]["finding_translation"].lower()


@pytest.mark.parametrize(("code", "entity", "passed_records", "failed_records", "dependencies"), [
    ("BP-FGT-001", "firewall/address",
     [{"name": "one", "subnet": "192.0.2.1/32"}, {"name": "two", "subnet": "192.0.2.2/32"}],
     [{"name": "duplicate-a", "subnet": "192.0.2.3/32"}, {"name": "duplicate-b", "subnet": "192.0.2.3/32"}], {}),
    ("BP-FGT-002", "firewall/service/custom",
     [{"name": "one", "tcp-portrange": "443"}, {"name": "two", "tcp-portrange": "8443"}],
     [{"name": "duplicate-a", "tcp-portrange": "80"}, {"name": "duplicate-b", "tcp-portrange": "80"}], {}),
    ("BP-FGT-003", "firewall/policy",
     [{"policyid": 1, "service": ["secure"]}], [{"policyid": 2, "service": ["web"]}],
     {"firewall/service/custom": [{"name": "secure", "tcp-portrange": "443"}, {"name": "web", "tcp-portrange": "80"}],
      "firewall/service/group": []}),
    ("BP-FGT-004", "firewall/policy",
     [{"policyid": 1, "service": ["secure"]}], [{"policyid": 2, "service": ["all"]}],
     {"firewall/service/custom": [{"name": "secure", "tcp-portrange": "443"}], "firewall/service/group": []}),
    ("BP-FGT-005", "firewall/policy",
     [{"policyid": 1, "dstaddr": ["local"], "dstintf": ["lan"]}],
     [{"policyid": 2, "dstaddr": ["all"], "dstintf": ["lan"]}],
     {"firewall/address": [{"name": "local"}], "firewall/addrgrp": [],
      "network/wan_interface": [{"name": "wan1"}], "system/zone": [], "system/sdwan": {}}),
    ("BP-FGT-006", "firewall/address",
     [{"name": "used"}], [{"name": "unused"}],
     {"firewall/policy": [{"policyid": 1, "srcaddr": ["used"]}], "firewall/addrgrp": []}),
    ("BP-FGT-007", "firewall/service/custom",
     [{"name": "used", "tcp-portrange": "443"}], [{"name": "unused", "tcp-portrange": "80"}],
     {"firewall/policy": [{"policyid": 1, "service": ["used"]}], "firewall/service/group": []}),
])
def test_campaign_renders_pass_partial_and_empty_for_each_control(
    campaign, code, entity, passed_records, failed_records, dependencies
):
    def evaluate(records):
        return _finding(campaign, code, {**dependencies, entity: records})

    passed = evaluate(passed_records)
    assert passed["status"].value == "PASSED"
    assert "control cumple" not in passed["details"]["finding_translation"]
    partial = evaluate([*passed_records, *failed_records])
    assert partial["status"].value == "PARTIAL"
    assert "requieren revisión" in partial["details"]["finding_translation"]
    assert partial["details"]["evidence_summary"].startswith("Objetos que requieren revisión:") or (
        partial["details"]["evidence_summary"].startswith("Servicios que requieren revisión:")
        or partial["details"]["evidence_summary"].startswith("Políticas que requieren revisión:")
    )
    empty = evaluate([])
    assert empty["status"].value == "NOT_APPLICABLE"
    assert "no hay" in empty["details"]["finding_translation"]


def test_campaign_shows_each_policy_reason_including_unresolved_references(campaign):
    finding = _finding(campaign, "BP-FGT-003", {
        "firewall/policy": [
            {"policyid": 1, "service": ["web"]},
            {"policyid": 2, "service": ["missing"]},
        ],
        "firewall/service/custom": [{"name": "web", "tcp-portrange": "80"}],
        "firewall/service/group": [],
    })
    evidence = finding["details"]["evidence_summary"]
    assert "1: service: web: tcp-portrange: Puertos prohibidos: [80]" in evidence
    assert "2: service: Referencias no resolubles: missing" in evidence


def test_campaign_keeps_unavailable_reason_instead_of_empty_state_template(campaign):
    rule = _rule(campaign, "BP-FGT-006")
    finding = HardeningEvaluator().evaluate_rules(
        [rule], {
            "firewall/address": {"results": [{"name": "one"}]},
            "firewall/policy": {"unavailable_reason": "Sin permiso de lectura"},
            "firewall/addrgrp": {"results": []},
        }, firmware_version="7.4.0", scope_name="root",
    ).findings[0]
    assert finding["status"].value == "NOT_APPLICABLE"
    assert "Sin permiso de lectura" in finding["details"]["evidence_summary"]
