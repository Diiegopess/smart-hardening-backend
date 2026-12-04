"""Interfaz base para exportadores de reportes de auditoría."""

import re
from abc import ABC, abstractmethod
from typing import ClassVar

from app.hardening.models import AuditFinding, AuditReport, RuleSeverity
from app.hardening.schemas import AuditReportExportRequest, FindingResponse
from app.hardening.presentation.presenters import (
    default_observed_summary,
    format_structured_evidence,
    normalize_fortios_text,
    present_finding,
    status_label,
)
from app.hardening.presentation.catalog import (
    DEFAULT_HARDENING_PRESENTATION_CATALOG,
    HardeningPresentationCatalog,
)


def ordered_report_findings(
    report: AuditReport | AuditReportExportRequest,
) -> list[tuple[AuditFinding | FindingResponse, str | None]]:
    """Ordena todos los hallazgos por código, conservando el ámbito de origen."""
    if isinstance(report, AuditReportExportRequest) and report.sections:
        findings = [
            (finding, section.name)
            for section in report.sections
            for finding in section.findings
        ]
    else:
        findings = [(finding, None) for finding in report.findings]

    def rule_code_key(
        entry: tuple[AuditFinding | FindingResponse, str | None],
    ) -> tuple[bool, tuple[tuple[int, int | str], ...]]:
        rule_code = entry[0].rule_code
        if not rule_code:
            return True, ()
        parts = re.split(r"(\d+)", str(rule_code).casefold())
        return False, tuple(
            (1, int(part)) if part.isdigit() else (0, part) for part in parts if part
        )

    return sorted(findings, key=rule_code_key)


def _normalized_field(value: str) -> str:
    return " ".join(value.split()).casefold()


def _without_expected_lines(
    value: str | None, catalog: HardeningPresentationCatalog
) -> str | None:
    if not value:
        return value
    prefix = catalog.messages["expected_label"].split("{values}", 1)[0].strip()
    if not prefix:
        return value
    lines = [
        line for line in value.splitlines()
        if not line.lstrip().casefold().startswith(prefix.casefold())
    ]
    return "\n".join(lines).strip() or None


def export_label(catalog: HardeningPresentationCatalog, key: str) -> str:
    return catalog.export_labels[key]


def section_metrics(
    section: object, catalog: HardeningPresentationCatalog
) -> str:
    return catalog.messages["export_section_metrics"].format(
        score_label=export_label(catalog, "score"),
        score=getattr(section, "score", 0.0),
        approved_label=export_label(catalog, "approved"),
        approved=getattr(section, "total_passed", 0),
        partial_label=export_label(catalog, "partial"),
        partial=getattr(section, "total_partial", 0),
        failed_label=export_label(catalog, "failed"),
        failed=getattr(section, "total_failed", 0),
        not_applicable_label=export_label(catalog, "not_applicable_plural"),
        not_applicable=getattr(section, "total_not_applicable", 0),
    )


def _append_presentation_field(
    fields: list[tuple[str, str]],
    label: str,
    value: str | None,
    seen_values: set[str],
) -> None:
    if not value:
        return
    normalized = _normalized_field(value)
    if normalized in seen_values:
        return
    fields.append((label, value))
    seen_values.add(normalized)


def finding_fields(
    finding: AuditFinding | FindingResponse,
    section_name: str | None = None,
    catalog: HardeningPresentationCatalog = DEFAULT_HARDENING_PRESENTATION_CATALOG,
) -> tuple[tuple[str, str], ...]:
    """Fichas Word/PDF con contenido claro generado por una única capa."""
    labels = catalog.export_labels
    presentation = present_finding(finding, catalog)
    scope = finding.scope.value if finding.scope is not None else None
    scope_label = (
        catalog.messages["export_scope_partition"].format(
            scope=scope or labels["partition"],
            partition=finding.partition_name,
        )
        if finding.partition_name
        else section_name or scope or labels["missing_value"]
    )
    severity_labels = {
        RuleSeverity.CRITICAL: labels["severity_critical"],
        RuleSeverity.HIGH: labels["severity_high"],
        RuleSeverity.MEDIUM: labels["severity_medium"],
        RuleSeverity.LOW: labels["severity_low"],
    }
    description = (
        finding.rule_description or finding.rule_name or labels["missing_value"]
    )
    criterion = presentation["compliance_criterion"]
    same_control_and_criterion = bool(
        criterion and _normalized_field(description) == _normalized_field(criterion)
    )
    fields = [
        (
            labels["rule_id"],
            str(finding.rule_code or finding.rule_id or labels["missing_value"]),
        )
    ]
    if same_control_and_criterion:
        fields.append((labels["control_and_criterion"], description))
    else:
        fields.append((labels["control"], description))
        _append_presentation_field(
            fields, labels["criterion"], criterion, set()
        )
    fields.extend(
        [
            (labels["scope"], scope_label),
            (
                labels["status"],
                catalog.messages["export_status_score"].format(
                    status=status_label(finding.status, catalog),
                    score=finding.compliance_score,
                ),
            ),
            (labels["severity"], severity_labels[finding.severity]),
        ]
    )
    seen_values = {_normalized_field(value) for _, value in fields}
    if same_control_and_criterion:
        seen_values.add(_normalized_field(criterion))
    observed_summary = presentation["observed_summary"]
    if observed_summary == default_observed_summary(finding.status, catalog):
        observed_summary = None
    technical_evidence = format_structured_evidence(
        getattr(finding, "details", None),
        catalog,
        include_expected=False,
        protect_sensitive=True,
    )
    if not technical_evidence:
        technical_evidence = presentation["technical_evidence"]
        if getattr(finding, "is_collection", False):
            stored_evidence = getattr(finding, "technical_evidence", None)
            summary_prefix = catalog.messages["collection_result_summary"].split("{status}", 1)[0]
            if stored_evidence and not stored_evidence.startswith(summary_prefix):
                technical_evidence = stored_evidence
            elif finding.current_value:
                technical_evidence = normalize_fortios_text(finding.current_value, catalog)
    technical_evidence = _without_expected_lines(technical_evidence, catalog)
    defaulted_fields = getattr(finding, "defaulted_fields", None) or {}
    for label, value in (
        (labels["observed_result"], observed_summary),
        (labels["interpretation"], presentation["finding_explanation"]),
        (labels["technical_evidence"], technical_evidence),
        (labels["risk_purpose"], presentation["rationale"]),
        (
            labels["defaulted_fields"],
            ", ".join(
                f"{field}: {value}" for field, value in defaulted_fields.items()
            )
            if defaulted_fields
            else None,
        ),
    ):
        _append_presentation_field(fields, label, value, seen_values)
    remediation = presentation["remediation"]
    remediation_cmd = getattr(finding, "remediation_cmd", None)
    if isinstance(remediation_cmd, str):
        remediation_cmd = remediation_cmd.strip() or None
    if remediation:
        _append_presentation_field(
            fields, labels["recommended_action"], remediation, seen_values
        )
    if remediation_cmd:
        command_label = labels["remediation_command"]
        command_value = remediation_cmd
        if not remediation:
            command_label = labels["recommended_action"]
        _append_presentation_field(fields, command_label, command_value, seen_values)
    return tuple(fields)


class BaseReportExporter(ABC):
    """Interfaz base para exportadores de reportes de auditoría."""

    content_type: ClassVar[str]
    file_extension: ClassVar[str]

    def __init__(
        self,
        catalog: HardeningPresentationCatalog = DEFAULT_HARDENING_PRESENTATION_CATALOG,
    ) -> None:
        self.catalog = catalog

    @abstractmethod
    def export(self, report: AuditReport | AuditReportExportRequest) -> bytes:
        """Genera el archivo a partir de un reporte persistido o un snapshot consolidado."""
        pass

    def build_filename(self, report_id: str | None = None) -> str:
        """Genera el nombre estándar sugerido del archivo adjunto."""
        identifier = f"_{report_id}" if report_id else ""
        return f"reporte_hardening{identifier}.{self.file_extension}"