# app/hardening/engine/pipeline.py
"""Pipeline central de evaluación de reglas de Hardening."""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from app.hardening.engine.compatibility import RuleCompatibilityFilter
from app.hardening.engine.evaluator import EvaluationSummary, HardeningEvaluator
from app.hardening.models import FindingStatus, HardeningRule, rule_rationale_from_data


def build_not_applicable_finding(
    rule: HardeningRule, reason: str, evidence: Optional[str] = None
) -> Dict[str, Any]:
    details = {"finding_translation": reason}
    if evidence:
        details["evidence_summary"] = evidence
    return {
        "rule_id": rule.id,
        "rule_code": rule.code,
        "rule_name": rule.name,
        "rule_description": getattr(rule, "description", None),
        "rule_rationale": rule_rationale_from_data(
            {"rule_spec": getattr(rule, "rule_spec", None)}
        ),
        "scope": getattr(rule, "scope", None),
        "status": FindingStatus.NOT_APPLICABLE,
        "reason": reason,
        "details": details,
        "compliance_score": 100.0,
        "severity": rule.default_severity,
        "expected_value": str(rule.compatibility),
        "remediation_cmd": None,
    }


@dataclass
class PipelineExecutionResult:
    """Resultado consolidado del pipeline con métricas totales y hallazgos unificados."""

    score: float
    total_passed: int
    total_partial: int
    total_failed: int
    total_not_applicable: int
    total_rules_evaluated: int
    applicable_rules: List[HardeningRule]
    all_findings: List[Dict[str, Any]]


class AuditEvaluationPipeline:
    """Coordina el filtrado de compatibilidad, ejecución de reglas y consolidación de hallazgos."""

    def __init__(
        self,
        evaluator: Optional[HardeningEvaluator] = None,
        compatibility_filter: Optional[RuleCompatibilityFilter] = None,
    ):
        self.evaluator = evaluator or HardeningEvaluator()
        self.compatibility = compatibility_filter or RuleCompatibilityFilter()

    def filter_rules(
        self,
        rules: Sequence[HardeningRule],
        fw_version: Optional[str],
        hw_profile: Optional[Dict[str, Any]],
        is_global_scope: bool,
    ) -> Tuple[List[HardeningRule], List[Dict[str, Any]]]:
        """Separa las reglas aplicables de las que resultan 'NOT_APPLICABLE'."""
        applicable: List[HardeningRule] = []
        na_findings: List[Dict[str, Any]] = []

        for rule in rules:
            if not self.compatibility.is_rule_in_scope(rule, is_global_scope=is_global_scope):
                continue

            incompatibility_reason = self.compatibility.get_incompatibility_reason(
                rule, fw_version, hw_profile
            )
            if incompatibility_reason is not None:
                na_findings.append(build_not_applicable_finding(
                    rule, incompatibility_reason, f"Firmware: {fw_version or 'N/A'}"
                ))
                continue

            applicable.append(rule)

        return applicable, na_findings

    def run(
        self,
        applicable_rules: List[HardeningRule],
        parsed_config: Dict[str, Any],
        preliminary_findings: Optional[List[Dict[str, Any]]] = None,
        fw_version: Optional[str] = None,
        scope_name: str = "global",
    ) -> PipelineExecutionResult:
        """Ejecuta el evaluador declarativo y consolida los hallazgos."""
        summary: EvaluationSummary = self.evaluator.evaluate_rules(
            rules=applicable_rules,
            parsed_config=parsed_config,
            firmware_version=fw_version,
            scope_name=scope_name,
        )

        base_na = preliminary_findings or []
        all_findings = summary.findings + base_na
        total_na = summary.total_not_applicable + len(base_na)
        total_evaluated = (
            summary.total_passed
            + summary.total_partial
            + summary.total_failed
            + total_na
        )

        return PipelineExecutionResult(
            score=summary.score,
            total_passed=summary.total_passed,
            total_partial=summary.total_partial,
            total_failed=summary.total_failed,
            total_not_applicable=total_na,
            total_rules_evaluated=total_evaluated,
            applicable_rules=applicable_rules,
            all_findings=all_findings,
        )