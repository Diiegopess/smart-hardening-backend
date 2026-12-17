"""Piloto del catálogo compacto: CIS-2.2.1 sobre 'system/global' desde el backup hasta el resultado.

Los nombres 'synthetic-*' son aliases y secciones SINTÉTICAS para probar el mecanismo;
no representan equivalencias reales de FortiOS.
"""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.hardening.exceptions import ConfigParsingError
from app.hardening.models import FindingStatus, RuleScope
from app.hardening.parsers import fortios_conf_parser
from app.hardening.parsers.fortios_conf_parser import FortiOSConfParser
from app.hardening.service import HardeningService
from tests.support.factories.hardening_factory import HardeningFactory

BENCHMARK = (
    Path(__file__).resolve().parents[3]
    / "app" / "hardening" / "benchmarks" / "cis" / "fortigate_7.4x_v1.0.1.json"
)
HEADER = "#config-version=FGT60F-7.4.12-FW-build2902-250101:opmode=0:vdom=0:user=admin\n"
MULTI_HEADER = "#config-version=FGT60F-7.4.12-FW-build2902-250101:opmode=0:vdom=1:user=admin\n"

SYNTHETIC_ENTRY = {
    "sections": ["config system global", "config synthetic-system-global"],
    "scope": "GLOBAL",
    "structure": "single_record",
    "fields": {"admintimeout": ["admintimeout", "synthetic-admin-idle"]},
}


def _pilot_rule():
    spec = next(
        rule
        for rule in json.loads(BENCHMARK.read_text(encoding="utf-8"))["rules"]
        if rule["id"] == "CIS-2.2.1"
    )
    return HardeningFactory.build_rule(
        code=spec["id"],
        scope=RuleScope(spec["scope"]),
        target_entity=spec["target_entity"],
        compatibility=spec["compatibility"],
        rule_spec=spec["rule_spec"],
    )


def _catalog(tmp_path: Path, entities: dict) -> Path:
    path = tmp_path / "backup_cli_sections.json"
    path.write_text(json.dumps({"entities": entities}), encoding="utf-8")
    return path


@pytest.fixture
def synthetic_catalog(tmp_path, monkeypatch):
    path = _catalog(tmp_path, {"system/global": SYNTHETIC_ENTRY})
    monkeypatch.setattr(fortios_conf_parser, "DEFAULT_CLI_SECTIONS_PATH", path)
    return path


def _global(body: str, section: str = "config system global", header: str = HEADER) -> str:
    return f"{header}{section}\n{body}end\n"


async def _audit(raw: str):
    rule = _pilot_rule()
    repository = SimpleNamespace(get_all_active_rules=AsyncMock(return_value=[rule]))
    result = await HardeningService(repository).evaluate_backup_file(
        file_content=raw, target_vdom="global"
    )
    (finding,) = result["findings"]
    return finding


def test_pilot_rule_uses_only_the_canonical_field():
    rule = _pilot_rule()
    assert rule.target_entity == "system/global"
    assert rule.scope == RuleScope.GLOBAL
    assert [check["field"] for check in rule.rule_spec["checks"]] == ["admintimeout"]


def test_real_catalog_entry_declares_canonical_name_among_searchable_names():
    entry = FortiOSConfParser()._catalog["system/global"]
    assert entry["sections"] == ["config system global"]
    assert entry["scope"] == "GLOBAL"
    assert entry["structure"] == "single_record"
    assert entry["fields"]["admintimeout"] == ["admintimeout"]
    assert all(canonical in names for canonical, names in entry["fields"].items())


@pytest.mark.anyio
@pytest.mark.parametrize(
    "body, expected_status",
    [
        ("    set admintimeout 10\n", FindingStatus.PASSED),
        ("    set admintimeout 480\n", FindingStatus.FAILED),
        ("    set admintimeout 0\n", FindingStatus.FAILED),
    ],
)
async def test_pilot_end_to_end_with_real_catalog(body, expected_status):
    finding = await _audit(_global('    set hostname "fw"\n' + body))
    assert finding["status"] == expected_status


@pytest.mark.anyio
@pytest.mark.parametrize("value, expected_status", [(10, FindingStatus.PASSED), (480, FindingStatus.FAILED)])
async def test_canonical_and_synthetic_alias_produce_equivalent_results(
    synthetic_catalog, value, expected_status
):
    canonical = await _audit(_global(f"    set admintimeout {value}\n"))
    alias = await _audit(_global(f"    set synthetic-admin-idle {value}\n"))
    alternative_section = await _audit(
        _global(f"    set admintimeout {value}\n", section="config synthetic-system-global")
    )

    assert canonical["status"] == alias["status"] == alternative_section["status"] == expected_status
    assert canonical["details"]["finding_translation"] == alias["details"]["finding_translation"] == alternative_section["details"]["finding_translation"]


@pytest.mark.anyio
async def test_non_compliant_explicit_value_does_not_fall_through_to_next_name(synthetic_catalog):
    finding = await _audit(
        _global("    set synthetic-admin-idle 480\n    set unrelated-field 10\n")
    )
    assert finding["status"] == FindingStatus.FAILED
    assert "480" in finding["details"]["evidence_summary"]


@pytest.mark.anyio
async def test_absence_is_failed_finding_while_conflict_is_explicit_error(synthetic_catalog):
    absent = await _audit(_global('    set hostname "fw"\n'))
    assert absent["status"] == FindingStatus.FAILED
    assert "ausente" in absent["details"]["evidence_summary"]

    with pytest.raises(ConfigParsingError) as excinfo:
        await _audit(_global("    set admintimeout 10\n    set synthetic-admin-idle 480\n"))
    reason = excinfo.value.details["reason"]
    assert "system/global.admintimeout" in reason
    assert "'admintimeout' (línea 3)" in reason and "'synthetic-admin-idle' (línea 4)" in reason
    assert "480" not in reason


def test_aliases_with_same_normalized_value_yield_single_canonical_value(synthetic_catalog):
    raw = _global('    set admintimeout 10\n    set synthetic-admin-idle "10"\n    set other x\n')
    record = FortiOSConfParser().parse(
        raw, rules=[{"target_entity": "system/global", "scope": "GLOBAL"}], target_vdom="global"
    ).cmdb_dump["system/global"]["results"]

    assert record["admintimeout"] == 10
    # Datos explícitos y campos no mapeados se conservan sin alteración.
    # El dato entre comillas se conserva como texto sin alterar.
    assert record["synthetic-admin-idle"] == "10"
    assert record["other"] == "x"


@pytest.mark.parametrize("value", ["disable", "0", "''", "a b"])
def test_present_value_counts_even_if_falsy(tmp_path, monkeypatch, value):
    path = _catalog(tmp_path, {"system/global": {**SYNTHETIC_ENTRY, "fields": {"synthetic-flag": ["synthetic-flag", "synthetic-flag-alt"]}}})
    monkeypatch.setattr(fortios_conf_parser, "DEFAULT_CLI_SECTIONS_PATH", path)
    raw = _global(f"    set synthetic-flag {value}\n")

    record = FortiOSConfParser().parse(
        raw, rules=[{"target_entity": "system/global", "scope": "GLOBAL"}], target_vdom="global"
    ).cmdb_dump["system/global"]["results"]

    assert record["synthetic-flag"] == FortiOSConfParser()._tokenize_value(value)


def test_nested_sub_block_value_is_not_read_as_the_record_field(synthetic_catalog):
    raw = _global("    config synthetic-sub\n        set synthetic-admin-idle 5\n    end\n    set other x\n")
    record = FortiOSConfParser().parse(
        raw, rules=[{"target_entity": "system/global", "scope": "GLOBAL"}], target_vdom="global"
    ).cmdb_dump["system/global"]["results"]

    assert "admintimeout" not in record


def test_alternative_sections_present_together_are_a_conflict(synthetic_catalog):
    raw = (
        HEADER
        + "config system global\n    set admintimeout 10\nend\n"
        + "config synthetic-system-global\n    set admintimeout 10\nend\n"
    )
    with pytest.raises(ConfigParsingError) as excinfo:
        FortiOSConfParser().parse(
            raw, rules=[{"target_entity": "system/global", "scope": "GLOBAL"}], target_vdom="global"
        )
    reason = excinfo.value.details["reason"]
    assert "'config system global' (línea 2)" in reason
    assert "'config synthetic-system-global' (línea 5)" in reason


def test_catalog_scope_reads_global_container_only(synthetic_catalog):
    raw = (
        MULTI_HEADER
        + "config global\nconfig system global\n    set admintimeout 10\nend\nend\n"
        + "config vdom\nedit root\nconfig synthetic-system-global\n    set admintimeout 480\nend\nnext\nend\n"
    )
    parser = FortiOSConfParser()
    rules = [{"target_entity": "system/global", "scope": "GLOBAL"}]

    assert parser.parse(raw, rules=rules, target_vdom="global").cmdb_dump["system/global"]["results"] == {
        "admintimeout": 10
    }
    assert "system/global" not in parser.parse(raw, rules=rules, target_vdom="root").cmdb_dump


def test_structure_mismatch_is_explicit(synthetic_catalog):
    raw = _global('    edit "x"\n    next\n')
    with pytest.raises(ConfigParsingError, match="registro único"):
        FortiOSConfParser().parse(
            raw, rules=[{"target_entity": "system/global", "scope": "GLOBAL"}], target_vdom="global"
        )


@pytest.mark.parametrize(
    "entry, message",
    [
        ({**SYNTHETIC_ENTRY, "fields": {"admintimeout": ["synthetic-admin-idle"]}}, "nombre canónico"),
        ({**SYNTHETIC_ENTRY, "fields": {"a": ["a", "x"], "b": ["b", "x"]}}, "'x'"),
        ({**SYNTHETIC_ENTRY, "sections": []}, "sections"),
        ({**SYNTHETIC_ENTRY, "scope": "PARTITION"}, "scope"),
        ({**SYNTHETIC_ENTRY, "structure": "table"}, "structure"),
        ({**SYNTHETIC_ENTRY, "defaults": {"admintimeout": 5}}, "defaults"),
    ],
)
def test_invalid_catalog_entries_fail_on_load(tmp_path, entry, message):
    with pytest.raises(ValueError, match=message):
        FortiOSConfParser(cli_sections_path=_catalog(tmp_path, {"system/global": entry}))
