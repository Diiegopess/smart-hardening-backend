"""Resolución de la ausencia: valor explícito, default documentado por versión y ausencia conservada.

Los fixtures son sintéticos y sin secretos. Las entradas 'synthetic-*' del catálogo de prueba no
representan defaults reales de FortiOS; los defaults reales viven en backup_cli_sections.json.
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
from app.hardening.schemas import HardeningProfileImportRequest
from app.hardening.service import HardeningService
from tests.support.factories.hardening_factory import HardeningFactory

BENCHMARKS = Path(__file__).resolve().parents[3] / "app" / "hardening" / "benchmarks"


def _header(version: str, vdom: int = 0) -> str:
    return f"#config-version=FGT60F-{version}-FW-build2902-250101:opmode=0:vdom={vdom}:user=admin\n"


def _results(raw: str, entity: str, scope: str = "GLOBAL", vdom: str = "global"):
    dump = FortiOSConfParser().parse(
        raw, rules=[{"target_entity": entity, "scope": scope}], target_vdom=vdom
    ).cmdb_dump
    return dump[entity]["results"] if entity in dump else None


GLOBAL_EXPLICIT_FALSY = "config system global\n    set strong-crypto disable\n    set admin-lockout-duration 0\nend\n"
GLOBAL_EMPTY = "config system global\n    set hostname \"FW\"\nend\n"


# --- Valor explícito frente a default -------------------------------------------------------


def test_explicit_value_prevails_even_when_falsy():
    record = _results(_header("7.4.12") + GLOBAL_EXPLICIT_FALSY, "system/global")

    assert record["strong-crypto"] == "disable"
    assert record["admin-lockout-duration"] == 0


@pytest.mark.parametrize("version", ["7.4.12", "7.4.13"])
def test_absent_field_receives_the_documented_default_of_each_verified_version(version):
    record = _results(_header(version) + GLOBAL_EMPTY, "system/global")

    assert record["strong-crypto"] == "enable"
    assert record["admin-lockout-threshold"] == 3
    assert record["admin-https-ssl-versions"] == ["tlsv1-2", "tlsv1-3"]
    assert record["hostname"] == "FW"


@pytest.mark.parametrize("version", ["7.4.11", "7.4.14", "7.2.8", "7.6.0"])
def test_versions_outside_verified_coverage_keep_the_absence(version):
    record = _results(_header(version) + GLOBAL_EMPTY, "system/global")

    assert "strong-crypto" not in record
    assert "admin-lockout-threshold" not in record


def test_unknown_version_keeps_the_absence():
    record = _results(GLOBAL_EMPTY, "system/global")

    assert FortiOSConfParser().inspect_metadata(GLOBAL_EMPTY).version == "7.2.x"
    assert "strong-crypto" not in record


def test_field_without_verifiable_default_stays_absent():
    # 'ssh-cbc-cipher' no figura en la referencia 7.4.12/7.4.13; 'timezone' tiene celda vacía.
    record = _results(_header("7.4.12") + GLOBAL_EMPTY, "system/global")

    assert "ssh-cbc-cipher" not in record
    assert "timezone" not in record


def test_unmapped_fields_are_not_completed_or_removed():
    raw = _header("7.4.12") + "config system global\n    set synthetic-unmapped keep\nend\n"
    record = _results(raw, "system/global")

    assert record["synthetic-unmapped"] == "keep"
    assert "admin-maintainer" not in record


# --- Alternativas antes del default ---------------------------------------------------------


def _synthetic_catalog(tmp_path, monkeypatch, entities: dict, versions=("7.4.12",)):
    path = tmp_path / "backup_cli_sections.json"
    path.write_text(
        json.dumps(
            {
                "default_sources": {
                    "synthetic-source": {
                        "versions": list(versions),
                        "reference": "https://example.test/{version}/{page}",
                        "absence_basis": "https://example.test/show",
                    }
                },
                "entities": entities,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(fortios_conf_parser, "DEFAULT_CLI_SECTIONS_PATH", path)


SYNTHETIC_ENTRY = {
    "sections": ["config synthetic setting"],
    "scope": "VDOM",
    "structure": "single_record",
    "fields": {
        "mode": ["mode", "synthetic-old-mode"],
        "sub.flag": ["sub.flag"],
    },
    "defaults": {
        "source": "synthetic-source",
        "page": "synthetic-page",
        "values": {"mode": "synthetic-default", "sub.flag": "enable"},
    },
}


def _synthetic(raw_body: str, vdom: str = "root"):
    raw = _header("7.4.12") + raw_body
    return _results(raw, "synthetic/setting", "VDOM", vdom)


def test_alternative_name_is_searched_before_the_default(tmp_path, monkeypatch):
    _synthetic_catalog(tmp_path, monkeypatch, {"synthetic/setting": SYNTHETIC_ENTRY})

    record = _synthetic("config synthetic setting\n    set synthetic-old-mode legacy\nend\n")

    assert record["mode"] == "legacy"


def test_default_never_replaces_a_found_value_that_fails_a_rule(tmp_path, monkeypatch):
    _synthetic_catalog(tmp_path, monkeypatch, {"synthetic/setting": SYNTHETIC_ENTRY})

    record = _synthetic("config synthetic setting\n    set mode \"\"\nend\n")

    assert record["mode"] == ""


def test_dotted_default_does_not_fabricate_its_parent_sub_block(tmp_path, monkeypatch):
    _synthetic_catalog(tmp_path, monkeypatch, {"synthetic/setting": SYNTHETIC_ENTRY})

    without_parent = _synthetic("config synthetic setting\nend\n")
    with_parent = _synthetic(
        "config synthetic setting\n    config sub\n        set other 1\n    end\nend\n"
    )

    assert without_parent == {"mode": "synthetic-default"}
    assert with_parent["sub"] == {"other": 1, "flag": "enable"}


def test_conflicting_aliases_still_fail_before_any_default(tmp_path, monkeypatch):
    _synthetic_catalog(tmp_path, monkeypatch, {"synthetic/setting": SYNTHETIC_ENTRY})

    with pytest.raises(ConfigParsingError, match="synthetic/setting.mode"):
        _synthetic("config synthetic setting\n    set mode a\n    set synthetic-old-mode b\nend\n")


# --- Secciones ausentes, vacías y colecciones -----------------------------------------------


def test_present_empty_singleton_receives_defaults_but_absent_singleton_is_not_created():
    empty = _header("7.4.12") + "config system snmp sysinfo\nend\n"

    assert _results(empty, "system.snmp/sysinfo") == {"status": "disable"}
    assert _results(_header("7.4.12") + GLOBAL_EMPTY, "system.snmp/sysinfo") is None


def test_empty_collection_has_no_fabricated_records():
    raw = _header("7.4.12") + "config firewall policy\nend\n"

    assert _results(raw, "firewall/policy", "VDOM", "root") == []


def test_empty_singleton_without_coverage_stays_empty():
    raw = _header("7.4.11") + "config system snmp sysinfo\nend\n"

    assert _results(raw, "system.snmp/sysinfo") == {}


# --- Aislamiento y herencia -----------------------------------------------------------------


MULTI_VDOM = (
    _header("7.4.13", vdom=1)
    + "config vdom\nedit root\nnext\nedit VD2\nnext\nend\n"
    + "config global\n"
    + "config system global\n    set strong-crypto disable\nend\n"
    + "end\n"
    + "config vdom\nedit root\n"
    + "config user setting\n    set auth-lockout-threshold 5\nend\n"
    + "end\n"
    + "config vdom\nedit VD2\n"
    + "config system settings\n    set opmode nat\nend\n"
    + "end\n"
)


def test_defaults_never_come_from_global_or_another_vdom():
    vd2 = _results(MULTI_VDOM, "user/setting", "VDOM", "VD2")
    root = _results(MULTI_VDOM, "user/setting", "VDOM", "root")

    assert vd2 is None
    assert root == {"auth-lockout-threshold": 5, "auth-lockout-duration": 0}
    assert _results(MULTI_VDOM, "system/global")["strong-crypto"] == "disable"
    assert _results(MULTI_VDOM, "system/settings", "VDOM", "VD2") == {
        "opmode": "nat",
        "firewall-session-dirty": "check-all",
    }
    assert _results(MULTI_VDOM, "system/settings", "VDOM", "root") is None


# --- Validación del catálogo ----------------------------------------------------------------


@pytest.mark.parametrize(
    "defaults, message",
    [
        ({"source": "missing", "page": "p", "values": {"mode": "x"}}, "no está declarada"),
        ({"source": "synthetic-source", "page": "p", "values": {"other": "x"}}, "no es un campo"),
        ({"source": "synthetic-source", "page": "p", "values": {"mode": 1}}, "texto CLI"),
        ({"source": "synthetic-source", "page": "p", "values": {"mode": ""}}, "texto CLI"),
        ({"source": "synthetic-source", "values": {"mode": "x"}}, "requiere exactamente"),
    ],
)
def test_invalid_defaults_are_rejected(tmp_path, monkeypatch, defaults, message):
    _synthetic_catalog(
        tmp_path, monkeypatch, {"synthetic/setting": {**SYNTHETIC_ENTRY, "defaults": defaults}}
    )

    with pytest.raises(ValueError, match=message):
        FortiOSConfParser()


def test_default_sources_require_exact_versions(tmp_path, monkeypatch):
    _synthetic_catalog(
        tmp_path, monkeypatch, {"synthetic/setting": SYNTHETIC_ENTRY}, versions=("7.4.x",)
    )

    with pytest.raises(ValueError, match="versiones exactas"):
        FortiOSConfParser()


def test_real_catalog_declares_defaults_only_for_canonical_fields_of_single_records():
    parser = FortiOSConfParser()
    with_defaults = {k: e for k, e in parser._catalog.items() if "defaults" in e}

    assert with_defaults
    for entity, entry in with_defaults.items():
        assert entry["structure"] == "single_record", entity
        assert set(entry["defaults"]["values"]) <= set(entry["fields"]), entity
    assert set(parser._default_sources) == {"fortios-cli-7.4"}
    assert parser._default_sources["fortios-cli-7.4"]["versions"] == ["7.4.12", "7.4.13"]


# --- Regla real de extremo a extremo --------------------------------------------------------


def _rule(rule_id: str):
    path = BENCHMARKS / "cis" / "fortigate_7.4x_v1.0.1.json"
    spec = next(
        rule
        for rule in HardeningProfileImportRequest.model_validate(
            json.loads(path.read_text(encoding="utf-8"))
        ).rules
        if rule.rule_id == rule_id
    )
    return HardeningFactory.build_rule(
        code=spec.rule_id,
        scope=RuleScope(spec.scope.value),
        target_entity=spec.target_endpoint,
        compatibility=spec.compatibility,
        rule_spec=spec.condition,
    )


async def _status(rule_id: str, raw: str):
    repository = SimpleNamespace(get_all_active_rules=AsyncMock(return_value=[_rule(rule_id)]))
    (finding,) = (await HardeningService(repository).evaluate_backup_file(file_content=raw))[
        "findings"
    ]
    return finding


async def test_rule_uses_default_explicit_value_and_absence_distinctly():
    by_default = await _status("CIS-2.1.9", _header("7.4.12") + GLOBAL_EMPTY)
    explicit = await _status("CIS-2.1.9", _header("7.4.12") + GLOBAL_EXPLICIT_FALSY)
    uncovered = await _status("CIS-2.1.9", _header("7.4.14") + GLOBAL_EMPTY)

    assert by_default["status"] == FindingStatus.PASSED
    assert explicit["status"] == FindingStatus.FAILED
    assert uncovered["status"] != FindingStatus.PASSED
    assert uncovered["details"]["finding_translation"] != by_default["details"]["finding_translation"]


async def test_documented_non_compliant_default_is_not_turned_into_compliance():
    raw = _header("7.4.13") + "config system password-policy\nend\n"

    finding = await _status("CIS-2.2.2", raw)

    assert finding["status"] == FindingStatus.FAILED
