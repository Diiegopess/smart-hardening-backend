"""Evaluación determinista de reglas sobre datos normalizados del dispositivo."""

from dataclasses import dataclass, field
import logging
import time
from typing import Any, Dict, List, Optional, Sequence

from app.hardening.engine._helpers import extract_rule_spec, extract_rule_target, read_rule_attr
from app.hardening.engine.resolver import RuleResolver
from app.hardening.engine.entity_records import EntityRecordExtractor, FieldResolver
from app.hardening.engine.metrics import build_audit_metrics_summary
from app.hardening.models import FindingStatus, RuleSeverity, rule_rationale_from_data
from app.hardening.engine.presentation import render_deterministic_result

logger = logging.getLogger(__name__)


@dataclass
class EvaluationSummary:
    score: float
    total_passed: int
    total_partial: int
    total_failed: int
    total_not_applicable: int
    findings: List[Dict[str, Any]] = field(default_factory=list)


class HardeningEvaluator:
    def __init__(
        self,
        resolver: Optional[RuleResolver] = None,
        field_resolver: Optional[FieldResolver] = None,
    ):
        self.field_resolver = field_resolver or FieldResolver()
        self.entity_extractor = EntityRecordExtractor(self.field_resolver)
        self.resolver = resolver or RuleResolver()
        self.resolver.entities_spec = self.field_resolver.sections_profile

    def evaluate_rules(
        self,
        rules: Sequence[Any],
        parsed_config: Dict[str, Any],
        firmware_version: Optional[str] = None,
        scope_name: str = "global",
    ) -> EvaluationSummary:
        firmware = firmware_version or "7.2.0"
        findings = []
        preparation_seconds = 0.0
        evaluation_seconds = 0.0
        presentation_seconds = 0.0
        for rule in rules:
            entity = extract_rule_target(rule)
            spec = extract_rule_spec(rule)
            adapted = {
                **spec,
                "id": str(read_rule_attr(rule, "code") or read_rule_attr(rule, "rule_id") or read_rule_attr(rule, "id") or ""),
                "title": str(read_rule_attr(rule, "name") or read_rule_attr(rule, "title") or ""),
                "entity": entity,
                "requirement": spec.get("requirement") or read_rule_attr(rule, "description") or "",
                "remediation": spec.get("remediation") or "",
            }
            started = time.perf_counter()
            prepared = self.entity_extractor.prepare(adapted, parsed_config, firmware)
            preparation_seconds += time.perf_counter() - started
            unavailable = prepared.unavailable_reason
            evaluated_rule = {**adapted, "quantifier": "all"} if unavailable else adapted
            started = time.perf_counter()
            result = self.resolver.evaluate_rule(
                evaluated_rule, [] if unavailable else prepared.records,
                scope_name, prepared.by_entity, firmware,
            )
            evaluation_seconds += time.perf_counter() - started
            if unavailable:
                result.status = "NOT_APPLICABLE"
                result.compliance_score = 100.0
                result.notes = str(unavailable)
                result.not_applicable_cause = "unavailable"
                result.failed_items_details = []
                result.passed_items_details = []
                result.failed_item_ids = []
                result.passed_items_count = 0
                result.failed_items_count = 0
                result.evaluated_items_count = 0
            started = time.perf_counter()
            details = render_deterministic_result(
                result, adapted, self.field_resolver.sections_profile,
            )
            presentation_seconds += time.perf_counter() - started
            severity = read_rule_attr(rule, "default_severity") or read_rule_attr(rule, "severity") or RuleSeverity.MEDIUM
            rationale = read_rule_attr(rule, "rationale") or rule_rationale_from_data({"rule_spec": read_rule_attr(rule, "rule_spec") or {}})
            findings.append({
                "rule_id": read_rule_attr(rule, "id") or read_rule_attr(rule, "rule_id"),
                "rule_code": adapted["id"],
                "rule_name": adapted["title"],
                "rule_description": read_rule_attr(rule, "description"),
                "rule_rationale": rationale,
                "scope": read_rule_attr(rule, "scope"),
                "status": FindingStatus(result.status),
                "compliance_score": result.compliance_score,
                "severity": severity,
                "expected_value": adapted["requirement"],
                "remediation_cmd": adapted["remediation"] or None,
                "details": details,
                "defaulted_fields": prepared.defaulted_fields,
            })

        logger.debug(
            "Hardening evaluation: rules=%d preparation_ms=%.2f evaluation_ms=%.2f presentation_ms=%.2f",
            len(findings), preparation_seconds * 1000, evaluation_seconds * 1000,
            presentation_seconds * 1000,
        )
        metrics = build_audit_metrics_summary(findings)
        return EvaluationSummary(
            metrics["score"],
            metrics["total_passed"],
            metrics["total_partial"],
            metrics["total_failed"],
            metrics["total_not_applicable"],
            findings,
        )
