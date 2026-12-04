# app/hardening/engine/evaluator.py
"""Orquestador de evaluación desacoplado que procesa especificaciones JSON de BD."""

import logging
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence, Union

from app.hardening.engine._helpers import extract_rule_spec, extract_rule_target, read_rule_attr
from app.hardening.engine.declarative import DeclarativeRuleEngine
from app.hardening.models import (
    FindingStatus,
    HardeningRule,
    RuleSeverity,
    rule_rationale_from_data,
)
from app.hardening.strategies.base import RuleResult
from app.hardening.presentation.presenters import (
    present_finding,
    present_finding_details,
)

logger = logging.getLogger(__name__)

PARTIAL_COMPLIANCE_THRESHOLD = 35.0


@dataclass
class EvaluationSummary:
    """DTO con el resultado consolidado de la evaluación del motor."""

    score: float
    total_passed: int
    total_partial: int
    total_failed: int
    total_not_applicable: int
    findings: List[Dict[str, Any]] = field(default_factory=list)


class HardeningEvaluator:
    """Orquestador de evaluación desacoplado que procesa especificaciones JSON de BD."""

    def __init__(
        self,
        partial_threshold: float = PARTIAL_COMPLIANCE_THRESHOLD,
        declarative_engine: Optional[DeclarativeRuleEngine] = None,
    ):
        self.declarative_engine = declarative_engine or DeclarativeRuleEngine()
        self.partial_threshold = partial_threshold

    @staticmethod
    def _infer_firmware_version(parsed_config: Dict[str, Any]) -> str:
        status_block = parsed_config.get("system/status") or parsed_config.get("status") or {}
        if isinstance(status_block, dict):
            results = status_block.get("results", status_block)
            if isinstance(results, dict) and results.get("version"):
                return str(results["version"])
        return "7.2.0"

    def evaluate_rules(
        self,
        rules: Sequence[Union[HardeningRule, Dict[str, Any]]],
        parsed_config: Dict[str, Any],
        firmware_version: Optional[str] = None,
    ) -> EvaluationSummary:
        passed = 0
        partial = 0
        failed = 0
        not_applicable = 0
        total_compliance_sum = 0.0
        evaluable_rules_count = 0
        findings: List[Dict[str, Any]] = []

        fw_version = firmware_version or self._infer_firmware_version(parsed_config)
        self.declarative_engine.field_resolver.clear_cache()

        for rule in rules:
            rule_id = read_rule_attr(rule, "id") or read_rule_attr(rule, "rule_id") or "TEST_RULE"
            rule_code = read_rule_attr(rule, "code") or read_rule_attr(rule, "rule_id") or rule_id
            rule_name = read_rule_attr(rule, "name") or read_rule_attr(rule, "title") or rule_code
            rule_description = read_rule_attr(rule, "description")
            rule_scope = read_rule_attr(rule, "scope")
            rule_severity = (
                read_rule_attr(rule, "default_severity")
                or read_rule_attr(rule, "severity")
                or RuleSeverity.MEDIUM
            )
            rule_spec = extract_rule_spec(rule)
            rule_rationale = read_rule_attr(rule, "rationale") or rule_rationale_from_data(
                {"rule_spec": rule_spec}
            )
            target_entity = extract_rule_target(rule)

            effective_spec = dict(rule_spec)
            if target_entity and not effective_spec.get("target_entity"):
                effective_spec["target_entity"] = target_entity

            rule_meta = {
                "id": rule_code,
                "name": rule_name,
                "severity": rule_severity,
                "target_entity": target_entity,
                "target_endpoint": target_entity,
                "required_endpoint": target_entity,
                "firmware_version": fw_version,
            }

            try:
                result: RuleResult = self.declarative_engine.evaluate_rule(
                    rule_meta=rule_meta,
                    rule_spec=effective_spec,
                    raw_dump=parsed_config,
                    firmware_version=fw_version,
                )
            except Exception as e:
                logger.error("Error evaluando la regla %s: %s", rule_code, str(e), exc_info=True)
                result = RuleResult(
                    status=FindingStatus.FAILED,
                    compliance_score=0.0,
                    current_value=f"Error interno de especificación/ejecución: {str(e)}",
                    expected_value="Sintaxis de regla y ejecución válida",
                )

            final_status = result.status
            rule_score = result.compliance_score

            if final_status == FindingStatus.PARTIAL and rule_score < self.partial_threshold:
                final_status = FindingStatus.FAILED

            if final_status == FindingStatus.NOT_APPLICABLE:
                not_applicable += 1
            else:
                evaluable_rules_count += 1
                total_compliance_sum += rule_score

                if final_status == FindingStatus.PASSED:
                    passed += 1
                elif final_status == FindingStatus.PARTIAL:
                    partial += 1
                else:
                    failed += 1

            presented = present_finding(SimpleNamespace(
                status=final_status,
                compliance_score=round(rule_score, 2),
                current_value=result.current_value,
                expected_value=result.expected_value,
                remediation_cmd=result.remediation_cmd or effective_spec.get("remediation_cmd"),
                reason=None,
                technical_evidence=None,
                raw_evidence=None,
                details=result.details,
                observed_summary=None,
                is_collection=effective_spec.get("type") == "collection",
                compliance_criterion=effective_spec.get("compliance_criterion"),
                rule_description=rule_description,
                finding_explanation=effective_spec.get("finding_explanation"),
                rationale=rule_rationale,
                remediation=effective_spec.get("remediation"),
                rule_rationale=rule_rationale,
            ))

            findings.append({
                "rule_id": rule_id,
                "rule_code": rule_code,
                "rule_name": rule_name,
                "rule_description": rule_description,
                "rule_rationale": rule_rationale,
                "is_collection": effective_spec.get("type") == "collection",
                "scope": rule_scope,
                "status": final_status,
                "compliance_score": round(rule_score, 2),
                "severity": rule_severity,
                "current_value": result.current_value,
                "expected_value": result.expected_value,
                "remediation_cmd": result.remediation_cmd or effective_spec.get("remediation_cmd"),
                "observed_summary": presented["observed_summary"],
                "compliance_criterion": presented["compliance_criterion"],
                "technical_evidence": presented["technical_evidence"],
                "finding_explanation": presented["finding_explanation"],
                "rationale": presented["rationale"],
                "remediation": presented["remediation"],
                "details": present_finding_details(result.details),
                "defaulted_fields": result.defaulted_fields,
            })

        score = (
            round(total_compliance_sum / evaluable_rules_count, 2)
            if evaluable_rules_count > 0
            else 100.0
        )

        return EvaluationSummary(
            score=score,
            total_passed=passed,
            total_partial=partial,
            total_failed=failed,
            total_not_applicable=not_applicable,
            findings=findings,
        )