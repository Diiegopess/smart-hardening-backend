"""Cobertura del catálogo compacto sobre las rutas que usan los perfiles FortiGate actuales.

Los fixtures son sintéticos y sin secretos. Los nombres 'synthetic-*' no representan
equivalencias reales de FortiOS.
"""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.hardening.exceptions import ConfigParsingError
from app.hardening.models import FindingStatus
from app.hardening.parsers import fortios_conf_parser
from app.hardening.parsers.fortios_conf_parser import FortiOSConfParser
from app.hardening.schemas import HardeningProfileImportRequest
from app.hardening.service import HardeningService
from app.hardening.services.profile_admin_service import ProfileAdminService
from tests.support.factories.hardening_factory import HardeningFactory

BENCHMARKS = Path(__file__).resolve().parents[3] / "app" / "hardening" / "benchmarks"
HEADER = "#config-version=FGT60F-7.4.12-FW-build2902-250101:opmode=0:vdom=0:user=admin\n"
MULTI_HEADER = "#config-version=FGT60F-7.4.12-FW-build2902-250101:opmode=0:vdom=1:user=admin\n"

# Rutas de reglas que el catálogo no cubre a propósito; se informan, no se ocultan.
REPORTED_EXCEPTIONS = {
    # Entradas heredadas (cabecera CLI) por discrepancia entre el ámbito de la regla y el dato.
    "alertemail/setting": {"mailto1"},
    "log.memory/setting": {"status"},
    "user/local": {"two-factor"},
    # Regla de colección con una ruta que no corresponde a la forma real del bloque.
    "system/sdwan": {"config.health-check"},
    # Endpoint de monitor: no existe sección CLI en un backup.
    "system/status": {"version"},
}


def _rule_paths(check: dict):
    for key in ("field", "field_a", "field_b"):
        if isinstance(check.get(key), str):
            yield check[key]
    if isinstance(check.get("expected"), dict):
        yield from _rule_paths(check["expected"])
    for key in ("any_of", "all_of"):
        for nested in check.get(key) or []:
            yield from _rule_paths(nested)


def _benchmark_rules():
    for path in sorted(BENCHMARKS.rglob("*.json")):
        profile = HardeningProfileImportRequest.model_validate(
            json.loads(path.read_text(encoding="utf-8"))
        )
        yield path, profile.rules


def _used_paths():
    used: dict = {}
    for _, rules in _benchmark_rules():
        for rule in rules:
            spec = rule.condition
            paths = used.setdefault(rule.target_endpoint, set())
            for check in [*spec.get("checks", []), *(spec.get("any_of") or [])]:
                paths.update(_rule_paths(check))
            if spec.get("filter"):
                paths.update(_rule_paths(spec["filter"]))
            if spec.get("identifier_field"):
                paths.add(spec["identifier_field"])
    return used


def _results(raw: str, entity: str, scope: str = "VDOM", vdom: str = "root"):
    dump = FortiOSConfParser().parse(
        raw, rules=[{"target_entity": entity, "scope": scope}], target_vdom=vdom
    ).cmdb_dump
    return dump[entity]["results"]


def _synthetic_catalog(tmp_path, monkeypatch, entities: dict):
    path = tmp_path / "backup_cli_sections.json"
    path.write_text(json.dumps({"entities": entities}), encoding="utf-8")
    monkeypatch.setattr(fortios_conf_parser, "DEFAULT_CLI_SECTIONS_PATH", path)


# --- Inventario de reglas frente al catálogo -------------------------------------------------


def test_catalog_covers_every_path_used_by_current_profiles():
    parser = FortiOSConfParser()
    uncovered = {}
    for entity, paths in _used_paths().items():
        entry = parser._catalog_entry(entity)
        searchable = set(entry.get("fields", {})) | set(parser._record_keys(entry).values()) | {"name"}
        missing = {path for path in paths if path not in searchable}
        if missing:
            uncovered[entity] = missing

    assert uncovered == REPORTED_EXCEPTIONS


def test_catalog_has_no_cross_field_aliases_or_duplicated_spellings():
    parser = FortiOSConfParser()
    for entity, entry in parser._catalog.items():
        names = [name for aliases in entry.get("fields", {}).values() for name in aliases]
        assert len(names) == len(set(names)), entity
        for canonical, aliases in entry.get("fields", {}).items():
            assert canonical in aliases, (entity, canonical)

    assert parser._catalog_entry("vpn/ssl/settings") is parser._catalog_entry("vpn.ssl/settings")
    assert parser._catalog_entry("log/fortianalyzer/setting") is parser._catalog_entry(
        "log.fortianalyzer/setting"
    )


def test_dot_and_slash_spellings_of_one_entity_cannot_both_be_declared(tmp_path, monkeypatch):
    entry = {"sections": ["config vpn ssl settings"], "scope": "VDOM", "structure": "single_record", "fields": {}}
    _synthetic_catalog(tmp_path, monkeypatch, {"vpn/ssl/settings": entry, "vpn.ssl/settings": entry})
    with pytest.raises(ValueError, match="duplica"):
        FortiOSConfParser()


# --- Identidad de registros ------------------------------------------------------------------

POLICIES = HEADER + """config firewall policy
    edit 7
        set name "web"
        set srcaddr "all" "10" "synthetic-grp"
        set service "HTTPS"
        set status disable
    next
    edit 3
        set policyid 3
        set status enable
    next
end
"""


def test_policy_identity_is_policyid_and_set_name_is_an_ordinary_field():
    policies = _results(POLICIES, "firewall/policy")
    assert [(p["policyid"], p.get("name")) for p in policies] == [(7, "web"), (3, None)]


def test_contradicting_identity_set_fails_explicitly():
    raw = POLICIES.replace("set policyid 3", "set policyid 4")
    with pytest.raises(ConfigParsingError, match="firewall/policy"):
        _results(raw, "firewall/policy")


def test_undeclared_key_defaults_to_name_and_a_different_set_name_fails(tmp_path, monkeypatch):
    entry = {"sections": ["config synthetic table"], "scope": "VDOM", "structure": "collection", "fields": {}}
    _synthetic_catalog(tmp_path, monkeypatch, {"synthetic/table": entry})
    same = HEADER + 'config synthetic table\n    edit "a"\n        set name "a"\n    next\nend\n'
    assert _results(same, "synthetic/table") == [{"name": "a"}]

    with pytest.raises(ConfigParsingError, match="synthetic/table"):
        _results(same.replace('set name "a"', 'set name "b"'), "synthetic/table")


def test_quoted_numeric_names_and_mixed_references_stay_strings():
    policy = _results(POLICIES, "firewall/policy")[0]
    assert policy["srcaddr"] == ["all", "10", "synthetic-grp"]
    assert policy["service"] == "HTTPS"

    raw = HEADER + 'config antivirus profile\n    edit "123"\n        set comment "x"\n    next\nend\n'
    assert _results(raw, "antivirus/profile")[0]["name"] == "123"


def test_cli_values_preserve_escaped_quotes_and_quoted_numbers():
    parser = FortiOSConfParser()
    assert parser._tokenize_value(r'"hello \"world\"" "123" 123') == [
        'hello "world"', "123", 123,
    ]
    with pytest.raises(ConfigParsingError) as error:
        parser._tokenize_value('"secret not closed')
    assert "secret" not in str(error.value)


@pytest.mark.anyio
async def test_collection_findings_are_identified_by_policyid():
    path = BENCHMARKS / "cis" / "CIS_FortiGate_Benchmark.json"
    profile = HardeningProfileImportRequest.model_validate_json(path.read_text(encoding="utf-8"))
    spec = next(rule for rule in profile.rules if rule.id == "CIS-FGT-3.1")
    rule = HardeningFactory.build_rule(**ProfileAdminService.build_rule_data(
        spec, profile.standard or profile.code, profile.target_platform, profile.category.value,
    ))
    repository = SimpleNamespace(get_all_active_rules=AsyncMock(return_value=[rule]))
    (finding,) = (await HardeningService(repository).evaluate_backup_file(file_content=POLICIES))[
        "findings"
    ]

    assert finding["status"] == FindingStatus.FAILED
    evidence = finding["details"]["evidence_summary"]
    assert "edit 7" in evidence and "edit 3" not in evidence


# --- Subbloques ------------------------------------------------------------------------------

ANTIVIRUS = HEADER + """config antivirus profile
    edit "av-a"
        config http
            set outbreak-prevention block
            set options scan
        end
        config ftp
            set outbreak-prevention disable
        end
    next
    edit "av-b"
        set comment "sin protocolos"
    next
end
config application list
    edit "app-a"
        config entries
            edit 1
                set category 2 6
                set action block
            next
            edit 2
                set action pass
            next
        end
    next
    edit "app-b"
    next
end
"""


def test_sub_blocks_stay_nested_under_their_parent_without_contamination():
    profiles = _results(ANTIVIRUS, "antivirus/profile")
    assert profiles[0]["http"] == {"outbreak-prevention": "block", "options": "scan"}
    assert profiles[0]["ftp"] == {"outbreak-prevention": "disable"}
    assert "outbreak-prevention" not in profiles[0]
    assert profiles[1] == {"name": "av-b", "comment": "sin protocolos"}

    apps = _results(ANTIVIRUS, "application/list")
    assert apps[0]["entries"] == [
        {"name": 1, "category": [2, 6], "action": "block"},
        {"name": 2, "action": "pass"},
    ]
    assert apps[1] == {"name": "app-b"}


def test_dotted_rule_path_reads_the_sub_block_value():
    from app.hardening.engine.operators import get_nested_value

    profile = _results(ANTIVIRUS, "antivirus/profile")[0]
    assert get_nested_value(profile, "http.outbreak-prevention") == "block"


def test_duplicate_field_or_sub_block_in_one_record_fails():
    duplicated = ANTIVIRUS.replace(
        "            set options scan\n", "            set options scan\n            set options none\n"
    )
    with pytest.raises(ConfigParsingError):
        _results(duplicated, "antivirus/profile")


def test_declared_sub_table_keys_keep_their_original_identity():
    raw = HEADER + """config system sdwan
    set status enable
    config members
        edit 1
            set interface "port1"
        next
    end
    config service
        edit 4
            set name "synthetic-rule"
        next
    end
end
config system admin
    edit "synthetic-admin"
        config gui-dashboard
            edit 23
                set name "Status"
                config widget
                    edit 1
                        set width 1
                    next
                end
            next
        end
    next
end
"""
    sdwan = _results(raw, "system/sdwan")
    assert sdwan["members"] == [{"seq-num": 1, "interface": "port1"}]
    assert sdwan["service"] == [{"id": 4, "name": "synthetic-rule"}]

    admin = _results(raw, "system/admin", "GLOBAL", "global")[0]
    assert admin["gui-dashboard"][0]["id"] == 23
    assert admin["gui-dashboard"][0]["name"] == "Status"
    assert admin["gui-dashboard"][0]["widget"] == [{"name": 1, "width": 1}]


# --- Ámbito GLOBAL/VDOM y dependencias WAN ----------------------------------------------------

MULTI_VDOM = MULTI_HEADER + """config vdom
edit root
next
edit VD2
next
end
config global
config system interface
    edit "port1"
        set vdom "root"
        set role wan
    next
    edit "port2"
        set vdom "VD2"
    next
end
end
config vdom
edit root
config firewall policy
    edit 1
        set status enable
    next
end
next
end
config vdom
edit VD2
config firewall policy
    edit 9
        set status disable
    next
end
next
end
"""


def test_vdom_isolation_and_interface_ownership_from_global_table():
    assert [p["policyid"] for p in _results(MULTI_VDOM, "firewall/policy", vdom="root")] == [1]
    assert [p["policyid"] for p in _results(MULTI_VDOM, "firewall/policy", vdom="VD2")] == [9]
    assert [i["name"] for i in _results(MULTI_VDOM, "system/interface", vdom="VD2")] == ["port2"]
    assert {i["name"]: i["vdom"] for i in FortiOSConfParser().inspect_interfaces(MULTI_VDOM)} == {
        "port1": "root",
        "port2": "VD2",
    }


def test_wan_dependency_reports_conflicting_alternative_sdwan_sections():
    raw = HEADER + """config system interface
    edit "port3"
        set type physical
    next
end
config system sdwan
    set status enable
end
config system virtual-wan-link
    set status enable
end
config router static
    edit 1
        set device "port3"
    next
end
"""
    with pytest.raises(ConfigParsingError, match="system/sdwan"):
        _results(raw, "network/wan_interface")


def test_wan_dependency_routes_use_their_sequence_key():
    raw = HEADER + """config system interface
    edit "port3"
        set type physical
    next
end
config router static
    edit 5
        set device "port3"
    next
end
"""
    (wan,) = _results(raw, "network/wan_interface")
    assert wan["name"] == "port3"
    assert wan["detection_method"] == "default_route"
