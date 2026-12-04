"""Presentación legible y centralizada de hallazgos de hardening."""

import re
from typing import Any, Dict

from app.hardening.evidence import is_sensitive_evidence_field, protect_evidence_value
from app.hardening.models import FindingStatus
from app.hardening.presentation.catalog import (
    DEFAULT_HARDENING_PRESENTATION_CATALOG,
    HardeningPresentationCatalog,
)


FORTIOS_LABELS = DEFAULT_HARDENING_PRESENTATION_CATALOG.value_labels
FORTIOS_FIELD_LABELS = DEFAULT_HARDENING_PRESENTATION_CATALOG.field_labels
_FORTIOS_LABEL_PATTERN = DEFAULT_HARDENING_PRESENTATION_CATALOG.value_pattern


def _catalog_message(
    catalog: HardeningPresentationCatalog, key: str, **values: Any
) -> str:
    return catalog.messages[key.casefold()].format(**values)


def normalize_fortios_text(
    value: Any,
    catalog: HardeningPresentationCatalog = DEFAULT_HARDENING_PRESENTATION_CATALOG,
) -> str:
    if value is None:
        return catalog.unavailable_value
    text = str(value).strip()
    if not text:
        return catalog.unavailable_value
    return catalog.value_pattern.sub(
        lambda match: catalog.value_labels[match.group(0).casefold()], text
    )


def fortios_field_label(
    value: Any,
    catalog: HardeningPresentationCatalog = DEFAULT_HARDENING_PRESENTATION_CATALOG,
) -> str:
    field = str(value or "").strip()
    normalized = re.sub(r"\s*\(default\)$", "", field, flags=re.IGNORECASE)
    if normalized.casefold() in catalog.field_labels:
        return catalog.field_labels[normalized.casefold()]
    return normalize_fortios_text(normalized, catalog).replace("-", " ").replace("_", " ").capitalize()


def present_finding_details(
    details: Any,
    catalog: HardeningPresentationCatalog = DEFAULT_HARDENING_PRESENTATION_CATALOG,
) -> Any:
    if not isinstance(details, dict) or not isinstance(details.get("evidence"), list):
        return details

    presented = dict(details)
    evidence_groups: list[dict[str, Any]] = []
    for group in details["evidence"]:
        if not isinstance(group, dict):
            continue
        presented_group = dict(group)
        if group.get("subject_label"):
            presented_group["subject_label"] = fortios_field_label(
                group["subject_label"], catalog
            )
        observations = group.get("observations")
        if isinstance(observations, list):
            presented_group["observations"] = [
                {
                    **observation,
                    "field_label": fortios_field_label(
                        observation.get("field"), catalog
                    ),
                    "observed_display": normalize_fortios_text(
                        observation.get("observed"), catalog
                    ),
                    "expected_display": (
                        normalize_fortios_text(observation["expected"], catalog)
                        if observation.get("expected") is not None
                        else None
                    ),
                }
                for observation in observations
                if isinstance(observation, dict)
            ]
        evidence_groups.append(presented_group)
    presented["evidence"] = evidence_groups
    return presented


def format_structured_evidence(
    details: Any,
    catalog: HardeningPresentationCatalog = DEFAULT_HARDENING_PRESENTATION_CATALOG,
    *,
    include_expected: bool = True,
    protect_sensitive: bool = False,
) -> str | None:
    if details is not None and not isinstance(details, dict):
        dump = getattr(details, "model_dump", None)
        if callable(dump):
            details = dump(exclude_unset=True)
    if not isinstance(details, dict):
        return None
    evidence = details.get("evidence")
    if not isinstance(evidence, list):
        return None

    merged_groups: list[dict[str, Any]] = []
    groups_by_key: dict[tuple[str | None, str | None], dict[str, Any]] = {}
    for group in evidence:
        if not isinstance(group, dict):
            continue
        subject = _text(group.get("subject"))
        subject_label = _text(group.get("subject_label"))
        group_key = (subject, subject_label) if subject else (None, None)
        merged_group = groups_by_key.get(group_key)
        if merged_group is None:
            merged_group = {
                "subject": subject,
                "subject_label": subject_label,
                "observations": [],
            }
            groups_by_key[group_key] = merged_group
            merged_groups.append(merged_group)

        observations = group.get("observations")
        if not isinstance(observations, list):
            continue
        for observation in observations:
            if not isinstance(observation, dict):
                continue
            raw_field = str(observation.get("field") or "")
            field = fortios_field_label(observation.get("field_label") or raw_field, catalog)
            observed = normalize_fortios_text(
                observation.get("observed_display") or observation.get("observed"), catalog
            )
            if protect_sensitive:
                observed = protect_evidence_value(raw_field, observed)
            existing = next(
                (
                    item
                    for item in merged_group["observations"]
                    if item["field"] == field and item["observed"] == observed
                ),
                None,
            )
            expected = observation.get("expected_display")
            if expected is None:
                expected = observation.get("expected")
            expected = (
                normalize_fortios_text(expected, catalog)
                if expected is not None
                else None
            )
            if existing is None:
                merged_group["observations"].append(
                    {
                        "field": field,
                        "observed": observed,
                        "expected": [expected] if expected else [],
                    }
                )
            elif expected and expected not in existing["expected"]:
                existing["expected"].append(expected)

    lines: list[str] = []
    for group in merged_groups:
        subject = group["subject"]
        subject_label = fortios_field_label(
            group["subject_label"] or _catalog_message(catalog, "element_label"),
            catalog,
        )
        if subject:
            if protect_sensitive and is_sensitive_evidence_field(group["subject_label"] or ""):
                subject = "Valor protegido"
            lines.append(f"{subject_label} {subject}:")
        for observation in group["observations"]:
            lines.append(f"{observation['field']}: {observation['observed']}")
            if include_expected and observation["expected"]:
                lines.append(
                    _catalog_message(
                        catalog,
                        "expected_label",
                        values="; ".join(observation["expected"]),
                    )
                )
    return "\n".join(lines) or None


def _humanize_legacy_evidence(
    value: str,
    catalog: HardeningPresentationCatalog = DEFAULT_HARDENING_PRESENTATION_CATALOG,
) -> str:
    text = normalize_fortios_text(value, catalog)
    text = re.sub(
        r"Fallo en campo\s+(?:['\"]([^'\"]+)['\"]|([^\r\n]+))",
        lambda match: (
            _catalog_message(
                catalog,
                "legacy_field_failure",
                field=fortios_field_label(
                    match.group(1) or match.group(2), catalog
                ),
            )
        ),
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"Fallo en evaluación de ['\"][^'\"]+['\"]",
        _catalog_message(catalog, "legacy_evaluation_failure"),
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"Valor actual \(([^)]+)\):",
        lambda match: _catalog_message(
            catalog,
            "legacy_observed_value",
            field=fortios_field_label(match.group(1), catalog),
        ),
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"Ninguna de las condiciones opcionales \(any_of\) se cumplió\.",
        _catalog_message(catalog, "legacy_any_of_failure"),
        text,
        flags=re.IGNORECASE,
    )
    return text


def status_label(
    status: Any,
    catalog: HardeningPresentationCatalog = DEFAULT_HARDENING_PRESENTATION_CATALOG,
) -> str:
    normalized = getattr(status, "value", status)
    return catalog.status_labels.get(
        str(normalized).casefold(), catalog.unclassified_status
    )


def default_observed_summary(
    status: Any,
    catalog: HardeningPresentationCatalog = DEFAULT_HARDENING_PRESENTATION_CATALOG,
) -> str:
    normalized = str(getattr(status, "value", status)).casefold()
    return catalog.observed_summaries.get(
        normalized, catalog.unknown_observed_summary
    )


def _is_redundant_explanation(
    explanation: str,
    criterion: str | None,
    catalog: HardeningPresentationCatalog,
) -> bool:
    normalized = _normalized_key(explanation)
    if (
        normalized.startswith(catalog.redundant_explanation_prefix)
        or normalized == _normalized_key(criterion)
        or _is_placeholder(explanation, catalog)
    ):
        return True
    return normalized in catalog.redundant_explanations or (
        normalized.startswith(catalog.partial_redundancy_prefix)
        and catalog.partial_redundancy_suffix in normalized
    )


def _text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _normalized_key(value: str | None) -> str:
    return " ".join((value or "").split()).casefold()


def _is_placeholder(
    value: str | None, catalog: HardeningPresentationCatalog
) -> bool:
    return _normalized_key(value) in catalog.placeholders


def _collection_criterion_from_expected(expected: str) -> str:
    criterion = re.sub(
        r"\s*\(\s*\d+\s*/\s*\d+\s+conformes\s*\)\s*$",
        "",
        expected,
        flags=re.IGNORECASE,
    )
    return criterion.strip()


def _humanize_collection_criterion(
    expected: str,
    catalog: HardeningPresentationCatalog = DEFAULT_HARDENING_PRESENTATION_CATALOG,
) -> str:
    criterion = _collection_criterion_from_expected(
        normalize_fortios_text(expected, catalog)
    )
    lines: list[str] = []
    for line in criterion.splitlines():
        line = line.strip()
        match = re.fullmatch(r"(.+?) sin \[(.*)\]", line, flags=re.IGNORECASE)
        if match:
            lines.append(
                _catalog_message(
                    catalog,
                    "collection_forbidden_values",
                    field=fortios_field_label(match.group(1), catalog),
                    values=match.group(2),
                )
            )
            continue

        match = re.fullmatch(r"(.+?) = (.+)", line)
        if match:
            lines.append(
                _catalog_message(
                    catalog,
                    "collection_equals",
                    field=fortios_field_label(match.group(1), catalog),
                    value=normalize_fortios_text(match.group(2), catalog),
                )
            )
            continue

        match = re.fullmatch(r"(.+?) ≠ (.+)", line)
        if match:
            lines.append(
                _catalog_message(
                    catalog,
                    "collection_not_equals",
                    field=fortios_field_label(match.group(1), catalog),
                    value=normalize_fortios_text(match.group(2), catalog),
                )
            )
            continue

        match = re.fullmatch(r"(.+?): configurado \(no vacío\)", line)
        if match:
            lines.append(
                _catalog_message(
                    catalog,
                    "collection_configured",
                    field=fortios_field_label(match.group(1), catalog),
                )
            )
            continue

        lines.append(line)
    return "\n".join(lines) or criterion


def present_finding(
    finding: Any,
    catalog: HardeningPresentationCatalog = DEFAULT_HARDENING_PRESENTATION_CATALOG,
) -> Dict[str, str | None]:
    current = _text(getattr(finding, "current_value", None))
    expected = _text(getattr(finding, "expected_value", None))
    reason = _text(getattr(finding, "reason", None))
    technical = _text(getattr(finding, "technical_evidence", None))
    raw_evidence = _text(getattr(finding, "raw_evidence", None))
    details = getattr(finding, "details", None)
    if details is not None and not isinstance(details, dict):
        dump = getattr(details, "model_dump", None)
        if callable(dump):
            details = dump(exclude_unset=True)

    status = getattr(finding, "status", None)
    state = status_label(status, catalog)
    compliance = getattr(finding, "compliance_score", 0)
    is_collection = bool(getattr(finding, "is_collection", False))
    structured_evidence = format_structured_evidence(details, catalog)

    observed = _text(getattr(finding, "observed_summary", None))
    normalized_current = (
        normalize_fortios_text(current, catalog) if current else None
    )
    if (
        not observed
        or _is_placeholder(observed, catalog)
        or _normalized_key(observed) == _normalized_key(current)
        or _normalized_key(normalize_fortios_text(observed, catalog))
        == _normalized_key(normalized_current)
    ):
        observed = default_observed_summary(status, catalog)

    criterion = _text(getattr(finding, "compliance_criterion", None))
    if not criterion:
        if is_collection:
            criterion = _text(getattr(finding, "rule_description", None))
        if not criterion and expected:
            criterion = (
                _humanize_collection_criterion(expected, catalog)
                if is_collection
                else normalize_fortios_text(expected, catalog)
            )
    if _is_placeholder(criterion, catalog):
        criterion = None

    evidence_parts: list[str] = []
    if structured_evidence:
        evidence_parts.append(structured_evidence)
    elif is_collection:
        evidence_parts.append(
            _catalog_message(
                catalog,
                "collection_result_summary",
                status=state,
                score=compliance,
            )
        )
    else:
        for source in (technical, raw_evidence, reason, current):
            normalized_source = (
                _humanize_legacy_evidence(source, catalog) if source else None
            )
            if normalized_source and not _is_placeholder(
                normalized_source, catalog
            ) and all(
                _normalized_key(normalized_source) != _normalized_key(existing)
                for existing in evidence_parts
            ):
                evidence_parts.append(normalized_source)

    explanation = _text(getattr(finding, "finding_explanation", None))
    if explanation and _is_redundant_explanation(explanation, criterion, catalog):
        explanation = None

    rationale = _text(getattr(finding, "rationale", None))
    if not rationale:
        rationale = _text(getattr(finding, "rule_rationale", None))
    if _is_placeholder(rationale, catalog):
        rationale = None

    remediation = _text(getattr(finding, "remediation", None))
    if _is_placeholder(remediation, catalog):
        remediation = None

    return {
        "observed_summary": observed,
        "compliance_criterion": criterion,
        "technical_evidence": "\n".join(evidence_parts) or None,
        "finding_explanation": explanation,
        "rationale": rationale,
        "remediation": remediation,
    }
