"""Presentación de resultados del motor mediante plantillas por regla."""

from typing import Any, Dict

from app.hardening.models import DeterministicRuleResult
from app.hardening.evidence import protect_evidence_value


def _display_value(field: str, value: Any) -> str:
    if value is None:
        return "<no configurado>"
    if isinstance(value, list):
        text = " ".join(str(item) for item in value) if value else "<vacío>"
        return protect_evidence_value(field, text)
    return protect_evidence_value(field, str(value))


def render_deterministic_result(
    result: DeterministicRuleResult,
    rule: Dict[str, Any],
    entities: Dict[str, Any],
) -> Dict[str, Any]:
    if result.status == "NOT_APPLICABLE":
        bucket = "not_applicable"
    elif result.status == "PASSED":
        bucket = "passed"
    elif result.status == "PARTIAL":
        bucket = "partial"
    else:
        bucket = "failed"

    evidence = []
    blocks = []
    item_reasons = []
    first_reason = result.notes or (
        "Todos los elementos evaluados cumplen el criterio."
        if result.status == "PASSED" else "No cumple el criterio"
    )
    if not result.notes and result.primary_failed_check is not None:
        check = result.primary_failed_check
        first_reason = protect_evidence_value(check.field, check.reason)
    for item in [*result.passed_items_details, *result.failed_items_details]:
        observations = []
        for check in item.checks:
            observed = protect_evidence_value(check.field, str(check.observed))
            expected = protect_evidence_value(check.field, str(check.expected))
            observations.append({
                "field": check.field,
                "observed": observed,
                "expected": expected,
                "matched": check.passed,
            })
            if not check.passed and first_reason == "No cumple el criterio":
                first_reason = protect_evidence_value(check.field, check.reason)
        evidence.append({
            "subject": item.item_id,
            "subject_label": "name",
            "matched": item.passed,
            "observations": observations,
        })
        if not item.passed:
            reasons = [
                f"{check.field or check.operator}: {protect_evidence_value(check.field, check.reason)}"
                for check in item.checks
                if not check.passed and check.contributes_to_failure
            ]
            if reasons:
                item_reasons.append(f"{item.item_id}: " + "; ".join(reasons))
        if item.passed or rule.get("aggregation") == "count":
            continue
        values_by_field = {
            field: value for field, value in item.raw_excerpt.items()
            if field not in {"id", "__entity__"}
            and not (field == "name" and str(value) == item.item_id)
        }
        for check in item.checks:
            if not check.passed and check.field:
                values_by_field.setdefault(check.field, check.observed)
        lines = [
            f"{field}: {_display_value(field, value)}"
            for field, value in values_by_field.items()
        ]
        if not lines:
            continue
        entity = item.raw_excerpt.get("__entity__", result.entity)
        spec = entities.get(entity, {})
        commands = spec.get("cli_commands") or spec.get("depends_on_cli") or []
        section = commands[0] if commands else f"config {entity.replace('/', ' ')}"
        if not section.startswith("config "):
            section = f"config {section}"
        if spec.get("entity_type") == "single_record":
            blocks.append("\n".join([section, *(f"    {line}" for line in lines)]))
        else:
            blocks.append("\n".join([
                section, f"    {item.item_id}", *(f"        {line}" for line in lines),
            ]))

    values = {
        "scope": result.scope,
        "passed_count": result.passed_items_count,
        "evaluated_count": result.evaluated_items_count,
        "failed_count": result.failed_items_count,
        "compliance_score": result.compliance_score,
        "reason": first_reason,
        "failed_items_summary": "\n\n".join(blocks),
        "failed_items_reasons": "\n".join(item_reasons),
    }
    templates = rule.get("output_template") or {}
    state = templates.get(bucket) or {}
    if bucket == "not_applicable" and result.not_applicable_cause != "empty":
        state = {}
    default_findings = {
        "passed": "En '{scope}', el control cumple.",
        "partial": "En '{scope}', el control cumple parcialmente: {passed_count}/{evaluated_count} elementos cumplen.",
        "failed": "En '{scope}', el control no cumple.",
        "not_applicable": "En '{scope}', el control no aplica.",
    }
    default_summaries = {
        "passed": "El control cumple.",
        "partial": "Cumplimiento parcial: {passed_count}/{evaluated_count} elementos conformes.",
        "failed": "El control no cumple: {passed_count}/{evaluated_count} elementos conformes.",
        "not_applicable": "El control no aplica: {reason}.",
    }
    finding_template = state.get("finding") or default_findings[bucket]
    summary_template = (
        state.get("summary")
        or state.get("finding")
        or default_summaries[bucket]
    )
    evidence_template = state.get("evidence") or (
        "{reason}\n\n{failed_items_summary}" if blocks else "{reason}"
    )
    if result.status == "PARTIAL" and result.condition_counts is not None:
        passed, total = result.condition_counts
        finding_template = (
            f"En '{{scope}}', el control cumple parcialmente: "
            f"{passed}/{total} condiciones principales cumplen."
        )
        summary_template = finding_template
        evidence_template = (
            "{reason}\n\n{failed_items_summary}" if blocks else "{reason}"
        )
    elif (
        result.status == "FAILED"
        and result.compliance_score > 0
        and templates.get("use_for_nonzero_score") is not True
    ):
        finding_template = "En '{scope}', el control no cumple ({compliance_score}%)."
        summary_template = finding_template
        evidence_template = (
            "{reason}\n\n{failed_items_summary}" if blocks else "{reason}"
        )
    summary = summary_template.format_map(values)
    if "summary" in state and "finding" not in state:
        finding_template = summary_template
    return {
        "evidence": evidence,
        "summary": summary,
        "finding_translation": finding_template.format_map(values),
        "evidence_summary": evidence_template.format_map(values).strip("\r\n"),
    }
