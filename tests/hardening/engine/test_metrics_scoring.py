from types import SimpleNamespace

import pytest

from app.hardening.engine.evaluator import HardeningEvaluator
from app.hardening.models import RuleScope, RuleSeverity


@pytest.mark.unit
def test_not_applicable_rule_is_excluded_from_final_score_denominator():
    applicable_rule = SimpleNamespace(
        id="SCORE-PASS",
        code="SCORE-PASS",
        name="Passing rule",
        default_severity=RuleSeverity.MEDIUM,
        target_entity="system/global",
        rule_spec={
            "type": "single_record",
            "target_path": "results",
            "checks": [
                {
                    "field": "hostname",
                    "operator": "equals",
                    "expected": "firewall",
                }
            ],
        },
    )
    not_applicable_rule = SimpleNamespace(
        id="SCORE-NA",
        code="SCORE-NA",
        name="Missing entity rule",
        default_severity=RuleSeverity.LOW,
        target_entity="system/dns",
        rule_spec={
            "type": "single_record",
            "target_path": "results",
            "checks": [
                {
                    "field": "primary",
                    "operator": "equals",
                    "expected": "1.1.1.1",
                }
            ],
        },
    )

    summary = HardeningEvaluator().evaluate_rules(
        rules=[applicable_rule, not_applicable_rule],
        parsed_config={
            "system/global": {"results": {"hostname": "firewall"}},
        },
    )

    assert summary.total_passed == 1
    assert summary.total_not_applicable == 1
    assert summary.score == 100.0
    assert [
        finding["status"].value for finding in summary.findings
    ] == ["PASSED", "NOT_APPLICABLE"]
