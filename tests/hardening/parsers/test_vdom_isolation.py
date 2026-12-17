from types import SimpleNamespace
from unittest.mock import patch

import pytest

from app.hardening.engine._helpers import extract_rule_entities
from app.hardening.exceptions import ConfigParsingError
from app.hardening.parsers.fortios_conf_parser import FortiOSConfParser
from app.hardening.services.live_audit_service import LiveAuditService


MULTI_VDOM_BACKUP = """
#config-version=FGT60F-7.2.8-build1234:vdom=1
config global
    config system interface
        edit "root-port"
            set vdom "root"
            set allowaccess ssh
        next
        edit "contable-port"
            set vdom "CONTABLE"
            set allowaccess https
        next
    end
end
config vdom
    edit "root"
        config firewall policy
            edit 1
                set action accept
            next
        end
    next
    edit "CONTABLE"
        config firewall policy
            edit 2
                set action deny
            next
        end
    next
end
"""


@pytest.mark.unit
@pytest.mark.parametrize(
    ("section", "identity", "name"),
    [
        ("firewall DoS-policy", "policyid", "dos-example"),
        ("firewall local-in-policy", "policyid", None),
        ("system snmp community", "id", "community-example"),
    ],
)
def test_fortinet_bp_collection_identity_matches_cli(section, identity, name):
    name_setting = f' set name "{name}"\n' if name else ""
    raw = f"config {section}\n edit 1\n{name_setting} next\nend\n"
    entry = FortiOSConfParser().parse_targeted_tree(raw, {section})[section]["results"][0]
    assert entry[identity] == 1
    assert entry.get("name") == name


@pytest.mark.unit
@pytest.mark.parametrize(
    ("section", "identity"),
    [("firewall DoS-policy", "policyid"), ("system snmp community", "id")],
)
def test_fortinet_bp_rejects_conflicting_identifiers(section, identity):
    raw = f"config {section}\n edit 1\n  set {identity} 2\n next\nend\n"
    with pytest.raises(ConfigParsingError, match="Identificador contradictorio"):
        FortiOSConfParser().parse_targeted_tree(raw, {section})


@pytest.mark.unit
def test_snmp_community_nested_hosts_keep_numeric_id():
    raw = """config system snmp community
 edit 1
  set name "community-example"
  config hosts
   edit 2
    set ip 192.0.2.1 255.255.255.255
   next
  end
 next
end
"""
    entry = FortiOSConfParser().parse_targeted_tree(raw, {"system snmp community"})
    assert entry["system snmp community"]["results"][0]["hosts"][0]["id"] == 2


@pytest.mark.unit
@pytest.mark.parametrize("vdom, interface", [("root", "root-port"), ("CONTABLE", "contable-port")])
def test_global_interface_table_is_segmented_by_owner_vdom(vdom, interface):
    result = FortiOSConfParser().parse(
        MULTI_VDOM_BACKUP,
        rules=[{"target_entity": "system/interface", "scope": "VDOM"}],
        target_vdom=vdom,
    )

    assert [item["name"] for item in result.cmdb_dump["system/interface"]["results"]] == [
        interface
    ]


@pytest.mark.unit
def test_unknown_vdom_does_not_fall_back_to_root_configuration():
    result = FortiOSConfParser().parse(
        MULTI_VDOM_BACKUP,
        rules=[{"target_entity": "firewall/policy", "scope": "VDOM"}],
        target_vdom="MISSING",
    )

    assert "firewall/policy" not in result.cmdb_dump


@pytest.mark.unit
def test_separate_vdom_blocks_are_merged_without_mixing_scopes():
    backup = """
config global
end
config vdom
edit root
config firewall policy
edit 1
set action accept
next
end
end
config vdom
edit other
config firewall policy
edit 2
set action deny
next
end
end
"""
    parser = FortiOSConfParser()
    tree = parser.parse_targeted_tree(backup, {"vdom", "global", "firewall policy"})
    vdoms = {entry["name"]: entry for entry in tree["vdom"]["results"]}
    assert vdoms["root"]["firewall policy"][0]["policyid"] == 1
    assert vdoms["other"]["firewall policy"][0]["policyid"] == 2


@pytest.mark.unit
def test_parse_all_vdoms_reuses_metadata():
    parser = FortiOSConfParser()
    with patch.object(parser.topology, "inspect_metadata", wraps=parser.topology.inspect_metadata) as inspect:
        results = parser.parse_all_vdoms(MULTI_VDOM_BACKUP)
    assert set(results) == {"global", "root", "CONTABLE"}
    assert inspect.call_count == 1


@pytest.mark.unit
def test_precomputed_tree_skips_target_block_planning():
    parser = FortiOSConfParser()
    rules = [{"entity": "firewall/policy", "scope": "VDOM"}]
    tree = parser.parse_targeted_tree(MULTI_VDOM_BACKUP, {"firewall policy"})
    with patch.object(parser, "_cli_blocks_for_entities", side_effect=AssertionError):
        result = parser.parse(
            MULTI_VDOM_BACKUP, rules=rules, target_vdom="root", precomputed_tree=tree
        )
    assert result.cmdb_dump["firewall/policy"]["results"][0]["policyid"] == 1


@pytest.mark.unit
def test_targeted_parse_collects_each_rule_dependency_once():
    parser = FortiOSConfParser()
    rules = [{"entity": "firewall/policy", "scope": "VDOM"}]
    with patch(
        "app.hardening.parsers.fortios_conf_parser.extract_rule_entities",
        wraps=extract_rule_entities,
    ) as collect:
        result = parser.parse(MULTI_VDOM_BACKUP, rules=rules, target_vdom="root")
    assert collect.call_count == 1
    assert result.cmdb_dump["firewall/policy"]["results"][0]["policyid"] == 1


@pytest.mark.unit
@pytest.mark.parametrize(
    "rules",
    [
        None,
        [],
        [{
            "target_entity": "firewall/policy",
            "scope": "VDOM",
            "precondition": {"__entity__": "system/interface"},
            "checks": [{"field": "action", "operator": "equals", "value": "accept"}],
        }],
    ],
)
def test_targeted_and_precomputed_tree_produce_same_result(rules):
    parser = FortiOSConfParser()
    tree = parser.parse_targeted_tree(
        MULTI_VDOM_BACKUP, parser.collect_target_cli_blocks(rules)
    )
    expected = parser.parse(
        MULTI_VDOM_BACKUP, rules=rules, target_vdom="root", precomputed_tree=tree
    )
    actual = parser.parse(MULTI_VDOM_BACKUP, rules=rules, target_vdom="root")
    assert actual == expected


@pytest.mark.unit
def test_targeted_parse_includes_rule_and_precondition_entities():
    parser = FortiOSConfParser(sections_profile={
        "system/main": {"cli_commands": ["config system main"]},
        "system/dependency": {"cli_commands": ["config system dependency"]},
        "system/unused": {"cli_commands": ["config system unused"]},
    })
    rules = [{
        "entity": "system/main",
        "scope": "GLOBAL",
        "precondition": {"__entity__": "system/dependency", "status": "enable"},
        "checks": [{"field": "mode", "operator": "equals", "value": "active"}],
    }]
    raw = (
        "config system main\n set mode active\nend\n"
        "config system dependency\n set status enable\nend\n"
        "config system unused\n set value ignored\nend\n"
    )
    blocks = parser.collect_target_cli_blocks(rules)
    tree = parser.parse_targeted_tree(raw, blocks)
    assert "system main" in tree
    assert "system dependency" in tree
    assert "system unused" not in tree


@pytest.mark.unit
def test_live_and_backup_select_same_nested_rule_dependencies():
    parser = FortiOSConfParser(sections_profile={
        "system/main": {"cli_commands": ["config system main"]},
        "system/dependency": {"cli_commands": ["config system dependency"]},
        "system/nested": {"cli_commands": ["config system nested"]},
    })
    rule = SimpleNamespace(
        target_entity="system/main", scope="VDOM",
        rule_spec={
            "precondition": {"__entity__": "system/dependency", "status": "ready"},
            "checks": [{"checks": [{"target_endpoint": "system/nested"}]}],
        },
    )
    service = LiveAuditService(None, None, None, None, None, None)
    connection = SimpleNamespace(api_capabilities={}, has_vdom_enabled=False)
    live = service._build_endpoint_targets(connection, [rule], False, "root")
    backup = parser.collect_target_cli_blocks([rule])
    assert set(live) == {"system/main", "system/dependency", "system/nested"}
    assert backup == {"global", "vdom", "system main", "system dependency", "system nested"}


@pytest.mark.unit
def test_wan_detection_does_not_use_another_vdoms_default_route():
    backup = """
#config-version=FGT60F-7.2.8-build1234:vdom=1
config global
    config system interface
        edit "root-port"
            set vdom "root"
        next
        edit "wan-sales"
            set vdom "sales"
            set role wan
        next
    end
end
config vdom
    edit "root"
        config router static
            edit 1
                set device "root-port"
            next
        end
    next
    edit "sales"
        config firewall policy
        end
    next
end
"""
    result = FortiOSConfParser().parse(
        backup,
        rules=[{"target_entity": "network/wan_interface", "scope": "VDOM"}],
        target_vdom="sales",
    )
    assert [item["name"] for item in result.cmdb_dump["network/wan_interface"]["results"]] == [
        "wan-sales"
    ]


@pytest.mark.unit
@pytest.mark.parametrize("interface_type", ["tunnel", "vdom-link"])
def test_internal_links_are_not_audited_as_wan(interface_type):
    backup = f"""
config system interface
    edit "link"
        set type {interface_type}
    next
end
config router static
    edit 1
        set device "link"
    next
end
"""
    result = FortiOSConfParser().parse(
        backup, rules=[{"target_entity": "network/wan_interface", "scope": "VDOM"}],
        target_vdom="root",
    )
    wan = result.cmdb_dump["network/wan_interface"]
    assert wan["results"] == []
    assert wan["unavailable_reason"]
