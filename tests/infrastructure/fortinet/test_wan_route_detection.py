import json
from pathlib import Path

import pytest

from app.hardening.parsers.fortios_conf_parser import FortiOSConfParser
from app.hardening.engine.declarative import DeclarativeRuleEngine
from app.hardening.models import FindingStatus
from app.infrastructure.integrations.fortinet.normalizers.network_normalizer import (
    FortinetNetworkNormalizer,
)
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider


@pytest.mark.unit
@pytest.mark.parametrize("destination", [None, "default", "0.0.0.0/0", "0.0.0.0 0.0.0.0", " 0.0.0.0   0.0.0.0 ", ["0.0.0.0", "0.0.0.0"]])
@pytest.mark.parametrize("device_key", ["device", "interface", "dev"])
def test_routes_override_role_and_preserve_declared_interface(destination, device_key):
    interfaces = [
        {"name": "wan1", "role": "wan"},
        {"name": "port3", "role": "undefined", "ip": ["203.0.113.2", "255.255.255.0"]},
    ]
    route = {device_key: "port3"}
    if destination is not None:
        route["dst"] = destination
    result = FortinetNetworkNormalizer().resolve_wan_interfaces(interfaces, {"results": [route]})
    assert [item.name for item in result] == ["port3"]
    assert result[0].role == "undefined"
    assert result[0].ip == "203.0.113.2 255.255.255.0"
    assert result[0].detection_method == "default_route"
    assert result[0].confidence == "high"
    assert interfaces[1]["role"] == "undefined"


@pytest.mark.unit
def test_multiple_routes_are_ranked_without_hiding_backup_or_ecmp_interfaces():
    interfaces = [{"name": name} for name in ("port1", "port2", "port3", "port4")]
    routes = [
        {"device": "port1", "distance": 20},
        {"device": "port2", "distance": 10, "priority": 2},
        {"device": "port3", "distance": 10, "priority": 1},
        {"device": "port4", "distance": 10, "priority": 1},
    ]
    result = FortinetNetworkNormalizer().resolve_wan_interfaces(interfaces, {"results": routes})
    assert [item.name for item in result] == ["port3", "port4", "port2", "port1"]
    assert [item.is_preferred for item in result] == [True, True, False, False]


@pytest.mark.unit
@pytest.mark.parametrize("route", [
    {"device": "port1", "status": "disable"},
    {"device": "port2"},
    {"device": "missing"},
    {"device": "port1", "blackhole": "enable"},
    {"gateway": "203.0.113.1"},
])
def test_unusable_default_routes_do_not_fall_back_to_lan_or_declared_wan(route):
    interfaces = [
        {"name": "lan", "role": "lan"},
        {"name": "port1", "role": "wan", "status": "up"},
        {"name": "port2", "status": "down"},
    ]
    assert FortinetNetworkNormalizer().resolve_wan_interfaces(interfaces, {"results": [route]}) == []


@pytest.mark.unit
def test_no_arbitrary_interface_fallback():
    assert FortinetNetworkNormalizer().resolve_wan_interface({"results": [{"name": "lan"}]}) is None


@pytest.mark.unit
@pytest.mark.parametrize("routing", [
    {"results": None}, {"results": ["invalid"]}, {"status": "error", "results": []},
])
def test_invalid_routing_data_cannot_be_replaced_with_role_hints(routing):
    with pytest.raises(ValueError):
        FortinetNetworkNormalizer().resolve_wan_interfaces([{"name": "wan1", "role": "wan"}], routing)


@pytest.mark.unit
@pytest.mark.parametrize("branch", ["6.4", "7.0", "7.2", "7.4"])
def test_static_route_dependency_is_available_in_each_supported_catalog_branch(branch):
    capability = FortinetSyntaxProvider().get_api_capabilities(branch)["router/static"]
    assert capability == {
        "endpoint": "cmdb/router/static",
        "scope_context": "vdom",
        "params": {"include_default": "1"},
    }


@pytest.mark.unit
def test_sdwan_expands_only_enabled_members_of_default_route_zone():
    interfaces = [{"name": name} for name in ("port1", "port2", "port3", "port4")]
    sdwan = {"results": {
        "status": "enable",
        "members": [
            {"interface": "port1", "zone": "ISP"},
            {"interface": "port2", "zone": "ISP"},
            {"interface": "port3", "zone": "OTHER"},
            {"interface": "port4", "zone": "ISP", "status": "disable"},
        ],
    }}
    result = FortinetNetworkNormalizer().resolve_wan_interfaces(
        interfaces, {"results": [{"sdwan-zone": "ISP"}]}, sdwan
    )
    assert [item.name for item in result] == ["port1", "port2"]
    assert all(item.detection_method == "sdwan_default_route" for item in result)


@pytest.mark.unit
def test_vdom_isolation_applies_before_route_selection():
    interfaces = [
        {"name": "port1", "vdom": "root", "role": "wan"},
        {"name": "port2", "vdom": "SALES"},
    ]
    routes = [{"device": "port1", "vdom": "root"}, {"device": "port2", "vdom": "SALES"}]
    result = FortinetNetworkNormalizer().resolve_wan_interfaces(
        interfaces, {"results": routes}, target_vdom="SALES"
    )
    assert [item.name for item in result] == ["port2"]


WAN_RULE = [{"target_entity": "network/wan_interface", "scope": "VDOM"}]


@pytest.mark.unit
def test_backup_joins_default_route_to_vlan_and_keeps_cli_values():
    raw = '''#config-version=FG60E-7.0.5-build0294:vdom=0
config system interface
    edit "wan1"
        set type physical
        set role wan
    next
    edit "uplink.100"
        set type vlan
        set ip 203.0.113.2 255.255.255.0
        set allowaccess ping https
    next
end
config router static
    edit 1
        set gateway 203.0.113.1
        set device "uplink.100"
    next
end
'''
    result = FortiOSConfParser().parse(raw, WAN_RULE).cmdb_dump["network/wan_interface"]["results"]
    assert [item["name"] for item in result] == ["uplink.100"]
    assert result[0]["allowaccess"] == ["ping", "https"]
    assert result[0]["detection_method"] == "default_route"


@pytest.mark.unit
@pytest.mark.parametrize("legacy_route", [None, "set virtual-wan-link enable", 'set device "virtual-wan-link"'])
def test_backup_extracts_sdwan_nested_members_without_changing_other_tables(legacy_route):
    raw = '''#config-version=FG60E-7.0.5-build0294:vdom=0
config system interface
    edit "port3"
        set type physical
    next
end
config system sdwan
    set status enable
    config members
        edit 1
            set interface "port3"
            set zone "ISP"
        next
    end
end
config router static
    edit 1
        set sdwan-zone "ISP"
    next
end
'''
    if legacy_route:
        raw = raw.replace("config system sdwan", "config system virtual-wan-link")
        raw = raw.replace('            set zone "ISP"\n', "")
        raw = raw.replace('set sdwan-zone "ISP"', legacy_route)
    result = FortiOSConfParser().parse(raw, WAN_RULE).cmdb_dump["network/wan_interface"]["results"]
    assert [item["name"] for item in result] == ["port3"]
    assert result[0]["detection_method"] == "sdwan_default_route"


@pytest.mark.unit
def test_backup_vdom_routes_cannot_select_another_vdom_interface():
    raw = '''#config-version=FG60E-7.0.5-build0294:vdom=1
config global
    config system interface
        edit "port1"
            set type physical
            set vdom "root"
            set role wan
        next
        edit "port2"
            set type physical
            set vdom "SALES"
        next
    end
end
config vdom
    edit "root"
        config router static
            edit 1
                set device "port1"
            next
        end
    next
    edit "SALES"
        config router static
            edit 1
                set dst 0.0.0.0 0.0.0.0
                set device "port2"
            next
        end
    next
end
'''
    parser = FortiOSConfParser()
    result = parser.parse(raw, WAN_RULE, target_vdom="SALES")
    assert [item["name"] for item in result.cmdb_dump["network/wan_interface"]["results"]] == ["port2"]
    assert {item["vdom"] for item in parser.inspect_interfaces(raw)} == {"root", "SALES"}


@pytest.mark.unit
def test_undetermined_wan_does_not_pass_management_service_check():
    raw = '''#config-version=FG60E-7.0.5-build0294:vdom=0
config system interface
    edit "port3"
        set type physical
    next
end
'''
    parsed = FortiOSConfParser().parse(raw, WAN_RULE)
    result = DeclarativeRuleEngine().evaluate_rule(
        rule_meta={"target_entity": "network/wan_interface"},
        rule_spec={"checks": [
            {"field": "allowaccess", "operator": "disjoint_tokens", "forbidden": ["https"]},
        ]},
        raw_dump=parsed.cmdb_dump,
    )
    assert result.status == FindingStatus.NOT_APPLICABLE
    assert "indeterminada" in result.current_value


@pytest.mark.unit
@pytest.mark.parametrize("code,bad_field,bad_value", [
    ("CIS-1.3", "allowaccess", ["https"]),
    ("CIS-2.3.3", "allowaccess", ["ping"]),
    ("CIS-4.1.6", "scan-botnet-connections", "disable"),
])
def test_builtin_wan_rules_evaluate_every_candidate(code, bad_field, bad_value):
    benchmark = Path(__file__).resolve().parents[3] / "app" / "hardening" / "benchmarks" / "cis" / "fortigate_7.4x_v1.0.1.json"
    rules = json.loads(benchmark.read_text(encoding="utf-8"))["rules"]
    rule = next(rule for rule in rules if rule.get("id") == code)
    good = {"name": "port3", "allowaccess": [], "scan-botnet-connections": "block"}
    bad = {**good, "name": "port4", bad_field: bad_value}
    result = DeclarativeRuleEngine().evaluate_rule(
        rule_meta=rule, rule_spec=rule["rule_spec"],
        raw_dump={"network/wan_interface": {"results": [good, bad]}},
    )
    assert result.status == FindingStatus.PARTIAL
    assert result.compliance_score == 50
    assert "port4" in result.current_value
