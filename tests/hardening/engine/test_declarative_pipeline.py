import json
import logging
from types import SimpleNamespace

import pytest

from app.hardening.engine.entity_catalog import EntityCatalog
from app.hardening.engine.entity_records import EntityRecordExtractor, FieldResolver
from app.hardening.engine.compatibility import RuleCompatibilityFilter
from app.hardening.engine.resolver import RuleResolver
from app.hardening.engine.evaluator import HardeningEvaluator
from app.hardening.schemas import HardeningRuleImportItem


@pytest.mark.unit
@pytest.mark.parametrize(
    ("record", "status"),
    [
        ({"ntpsync": "enable", "type": "fortiguard"}, "PASSED"),
        ({"ntpsync": "enable", "type": "custom", "ntpserver": ["ntp.local"]}, "PASSED"),
        ({"ntpsync": "enable", "type": "custom", "ntpserver": []}, "PARTIAL"),
    ],
)
def test_nested_alternatives(record, status):
    rule = {
        "id": "NTP", "title": "NTP", "entity": "system/ntp", "quantifier": "all",
        "checks": [
            {"field": "ntpsync", "operator": "equals", "value": "enable"},
            {"logic": "OR", "checks": [
                {"field": "type", "operator": "equals", "value": "fortiguard"},
                {"field": "ntpserver", "operator": "is_configured"},
            ]},
        ],
    }
    result = HardeningEvaluator().evaluate_rules([rule], {"system/ntp": {"results": record}})
    assert result.findings[0]["status"].value == status


@pytest.mark.unit
def test_default_provenance_is_preserved():
    rule = {
        "id": "DEFAULT", "title": "Default", "entity": "alertemail/setting",
        "quantifier": "all",
        "checks": [{"field": "severity", "operator": "equals", "value": "information"}],
    }
    result = HardeningEvaluator().evaluate_rules(
        [rule], {"alertemail/setting": {"results": {}}}
    )
    assert result.findings[0]["defaulted_fields"] == {
        "alertemail/setting.severity": "information"
    }


@pytest.mark.unit
def test_prepared_entities_keep_dependencies_defaults_and_missing_reason():
    catalog = EntityCatalog({
        "system/main": {
            "entity_type": "single_record",
            "field_aliases": {"mode": ["old-mode"]},
            "defaults": [{"version_constraint": "*", "values": {"enabled": "yes"}}],
        },
        "system/dependency": {"entity_type": "single_record"},
    })
    extractor = EntityRecordExtractor(FieldResolver(catalog=catalog))
    rule = {
        "entity": "system/main",
        "precondition": {"__entity__": "system/dependency", "status": "ready"},
        "checks": [{"field": "mode"}, {"field": "enabled"}],
    }
    data = {"system/main": {"results": {"old-mode": "active"}}}
    prepared = extractor.prepare(rule, data, "7.4.0")
    assert prepared.records == [{
        "old-mode": "active", "mode": "active", "enabled": "yes",
        "__entity__": "system/main",
    }]
    assert prepared.by_entity["system/dependency"] == []
    assert prepared.defaulted_fields == {"system/main.enabled": "yes"}
    assert prepared.unavailable_reason == "No se obtuvieron datos para: system/dependency."


@pytest.mark.unit
@pytest.mark.parametrize("data", [
    {},
    {"entities": {"system/global": {"entity_type": "invalid"}}},
    {"entities": {"system/global": {"depends_on_cli": 123}}},
    {"entities": {"system/global": {"shared_global": "false"}}},
    {"entities": {"system.global": {}, "system/global": {}}},
])
def test_invalid_catalog_is_rejected(tmp_path, data):
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError):
        EntityCatalog.load(path)


@pytest.mark.unit
def test_missing_catalog_is_not_silently_ignored(tmp_path):
    with pytest.raises(FileNotFoundError):
        EntityCatalog.load(tmp_path / "missing.json")


@pytest.mark.unit
def test_stage_metrics_do_not_log_configuration_values(caplog):
    secret = "synthetic-private-value"
    rule = {
        "id": "LOG", "title": "Log", "entity": "system/global",
        "checks": [{"field": "hostname", "operator": "equals", "value": "expected"}],
    }
    with caplog.at_level(logging.DEBUG, logger="app.hardening.engine.evaluator"):
        HardeningEvaluator().evaluate_rules(
            [rule], {"system/global": {"results": {"hostname": secret}}}
        )
    assert "preparation_ms=" in caplog.text
    assert "evaluation_ms=" in caplog.text
    assert "presentation_ms=" in caplog.text
    assert secret not in caplog.text


@pytest.mark.unit
def test_field_resolution_reflects_mutated_record():
    resolver = FieldResolver(sections_profile={})
    record = {"value": "first"}
    assert resolver.resolve(record, "value").value == "first"
    record["value"] = "second"
    assert resolver.resolve(record, "value").value == "second"


@pytest.mark.unit
@pytest.mark.parametrize("records", [[], [{"value": "yes"}]])
@pytest.mark.parametrize("nested", [False, True])
def test_invalid_logic_is_rejected_without_depending_on_records(records, nested):
    check = {"field": "value", "value": "yes"}
    rule = {"id": "INVALID", "entity": "test", "checks": [check], "logic": "INVALID"}
    if nested:
        rule["logic"] = "AND"
        rule["checks"] = [{"logic": "INVALID", "checks": [check]}]
    with pytest.raises(ValueError, match="Lógica no soportada"):
        RuleResolver().evaluate_rule(rule, records, "root")
    with pytest.raises(ValueError, match="Lógica no soportada"):
        HardeningRuleImportItem.model_validate({**rule, "title": "Invalid"})


@pytest.mark.unit
@pytest.mark.parametrize(("firmware", "minimum", "maximum", "compatible"), [
    ("7.4.0", "7.4", "7.4", True),
    ("v7.4.0-build1234", None, "7.4", True),
    ("7.3.9", "7.4", None, False),
    ("7.4.1", None, "7.4", False),
    ("invalid", "7.4", None, False),
])
def test_version_limits_match_compatibility_filter(firmware, minimum, maximum, compatible):
    bounds = {"min_version": minimum, "max_version": maximum}
    rule = {"id": "V", "entity": "test", "checks": [{"field": "value", "value": "yes"}], **bounds}
    filtered = RuleCompatibilityFilter.get_incompatibility_reason(
        SimpleNamespace(compatibility=bounds, id="V", code="V"), firmware
    ) is None
    result = RuleResolver().evaluate_rule(rule, [{"value": "yes"}], "root", fw_version=firmware)
    assert filtered == compatible
    assert (result.status != "NOT_APPLICABLE") == compatible


@pytest.mark.unit
def test_invalid_version_bound_is_rejected():
    bounds = {"max_version": "not-a-version"}
    rule = {"id": "V", "entity": "test", "checks": [{"field": "value"}], **bounds}
    with pytest.raises(ValueError, match="max_version"):
        RuleResolver().evaluate_rule(rule, [], "root")
    with pytest.raises(ValueError, match="max_version"):
        RuleCompatibilityFilter.get_incompatibility_reason(
            SimpleNamespace(compatibility=bounds, id="V", code="V"), "7.4"
        )
    with pytest.raises(ValueError, match="max_version"):
        HardeningRuleImportItem.model_validate({**rule, "title": "Invalid"})


@pytest.mark.unit
@pytest.mark.parametrize("bounds", [
    {"min_version": "7.4", "max_version": "7.2"},
    {"min_version": "invalid"},
])
def test_invalid_bounds_in_compatibility_are_rejected_on_import(bounds):
    with pytest.raises(ValueError, match="min_version"):
        HardeningRuleImportItem.model_validate({
            "id": "V", "title": "Invalid", "entity": "test",
            "checks": [{"field": "value"}], "compatibility": bounds,
        })


@pytest.mark.unit
def test_invalid_quantifier_is_rejected_on_import():
    with pytest.raises(ValueError, match="Cuantificador no soportado"):
        HardeningRuleImportItem.model_validate({
            "id": "V", "title": "Invalid", "entity": "test",
            "checks": [{"field": "value"}], "quantifier": "invalid",
        })


@pytest.mark.unit
def test_indexed_records_do_not_reuse_previous_field_values():
    catalog = EntityCatalog({
        "test/items": {"entity_type": "collection", "field_aliases": {"mode": ["old-mode"]}}
    })
    extractor = EntityRecordExtractor(FieldResolver(catalog=catalog))
    rule = {"entity": "test/items", "checks": [{"field": "mode"}]}
    for index in range(100):
        prepared = extractor.prepare(
            rule, {"test/items": {"results": {"id": {"old-mode": str(index)}}}}, "7.4"
        )
        assert prepared.records[0]["mode"] == str(index)


@pytest.mark.unit
def test_literal_expected_values_do_not_create_default_provenance():
    catalog = EntityCatalog({
        "test/item": {"entity_type": "single_record", "defaults": [
            {"values": {"unrelated": "default"}},
        ]},
    })
    extractor = EntityRecordExtractor(FieldResolver(catalog=catalog))
    rule = {"entity": "test/item", "checks": [
        {"field": "settings", "operator": "equals", "value": {"field": "unrelated"}},
    ]}
    prepared = extractor.prepare(rule, {"test/item": {"results": {}}}, "7.4")
    assert prepared.defaulted_fields == {}


@pytest.mark.unit
def test_literal_dotted_field_wins_over_nested_value_and_firmware_default():
    catalog = EntityCatalog({
        "test/item": {"entity_type": "single_record", "defaults": [
            {"values": {"http.status": "disabled"}},
        ]},
    })
    evaluator = HardeningEvaluator(field_resolver=FieldResolver(catalog=catalog))
    rule = {"id": "DOT", "entity": "test/item", "checks": [
        {"field": "http.status", "operator": "equals", "value": "enabled"},
    ]}
    finding = evaluator.evaluate_rules([rule], {"test/item": {"results": {
        "http.status": "enabled", "http": {"status": "disabled"},
    }}}).findings[0]
    assert finding["status"].value == "PASSED"
    assert finding["defaulted_fields"] == {}


@pytest.mark.unit
def test_invalid_expected_version_is_rejected_before_records_and_at_import():
    rule = {"id": "V", "title": "Version", "entity": "test", "checks": [
        {"field": "version", "operator": "version_gte", "value": "invalid"},
    ]}
    with pytest.raises(ValueError, match="versión esperada"):
        RuleResolver().evaluate_rule(rule, [], "root")
    with pytest.raises(ValueError, match="versión esperada"):
        HardeningRuleImportItem.model_validate(rule)
