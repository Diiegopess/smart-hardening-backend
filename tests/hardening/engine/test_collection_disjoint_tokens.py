import pytest

from app.hardening.engine.evaluator import HardeningEvaluator


def evaluate_interfaces(records, **condition):
    rule = {
        "id": "TEST-ACCESS",
        "title": "Management access",
        "entity": "system/interface",
        "quantifier": "all",
        "checks": [{
            "field": "allowaccess",
            "operator": "not_contains_any",
            "value": ["http", "https"],
        }],
        **condition,
    }
    return HardeningEvaluator().evaluate_rules(
        [rule], {"system/interface": {"results": records}}
    ).findings[0]


@pytest.mark.unit
@pytest.mark.parametrize("value", [None, "", [], "ssh ping"])
def test_missing_or_safe_access_is_compliant(value):
    finding = evaluate_interfaces([{"name": "port1", "allowaccess": value}])
    assert finding["status"].value == "PASSED"


@pytest.mark.unit
def test_partial_collection_has_accurate_percentage():
    finding = evaluate_interfaces([
        {"name": "safe", "allowaccess": "ssh"},
        {"name": "unsafe", "allowaccess": "ssh https"},
    ])
    assert finding["status"].value == "PARTIAL"
    assert finding["compliance_score"] == 50
    assert "unsafe" in finding["details"]["evidence_summary"]


@pytest.mark.unit
@pytest.mark.parametrize("required,status", [(False, "NOT_APPLICABLE"), (True, "FAILED")])
def test_empty_collection_respects_required_flag(required, status):
    assert evaluate_interfaces([], require_non_empty=required)["status"].value == status
