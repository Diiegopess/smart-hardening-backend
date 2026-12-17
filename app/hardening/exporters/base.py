"""Interfaz base para exportadores de reportes de auditoría."""

import logging
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import ClassVar, Mapping

from app.hardening.models import AuditFinding, AuditReport, RuleSeverity
from app.hardening.schemas import AuditReportExportRequest, FindingResponse
from app.hardening.evidence import protect_evidence_value

logger = logging.getLogger(__name__)
_COLLECTION_SUMMARY_THRESHOLD = 10


@dataclass(frozen=True)
class HardeningPresentationCatalog:
    status_labels: Mapping[str, str]
    messages: Mapping[str, str]
    export_labels: Mapping[str, str]
    unclassified_status: str


DEFAULT_HARDENING_PRESENTATION_CATALOG = HardeningPresentationCatalog(
    status_labels={
        "passed": "Cumple",
        "partial": "Parcial",
        "failed": "No cumple",
        "not_applicable": "No aplica",
    },
    messages={
        "export_status_score": "{status} ({score}%)",
        "export_scope_partition": "{scope}: {partition}",
        "export_evidence_counts": (
            "Objetos evaluados: {total} | Cumplen: {passed} | "
            "No cumplen: {failed} | Sin resultado: {unknown}"
        ),
        "export_evidence_fields": "Campos evaluados: {fields}",
        "export_evidence_missing_fields": "Objetos sin información de campos: {count}",
        "export_section_metrics": (
            "{score_label}: {score:.1f}% | {approved_label}: {approved} | "
            "{partial_label}: {partial} | "
            "{failed_label}: {failed} | {not_applicable_label}: {not_applicable}"
        ),
    },
    export_labels={
        "report_title": "Reporte Ejecutivo de Hardening",
        "evaluation_id": "ID Evaluación",
        "device": "Dispositivo",
        "execution_date": "Fecha de Ejecución",
        "global_score": "Puntaje Global",
        "score": "Puntaje",
        "compliance_score": "Puntaje de Cumplimiento",
        "approved": "Aprobadas",
        "partial": "Parciales",
        "failed": "Fallidas",
        "not_applicable": "No Aplica",
        "not_applicable_plural": "No aplican",
        "section_details": "Detalle de Hallazgos",
        "findings_details": "Detalle de Hallazgos",
        "rule_id": "Regla ID",
        "control": "Control",
        "control_and_criterion": "Control y criterio",
        "criterion": "Criterio de cumplimiento",
        "scope": "Ámbito",
        "status": "Estado",
        "severity": "Severidad",
        "summary": "Resumen del control",
        "observed_result": "Resultado observado",
        "technical_evidence": "Evidencia técnica",
        "missing_evidence_fields": "Sin campos disponibles",
        "risk_purpose": "Riesgo / propósito",
        "defaulted_fields": "Campos evaluados con valor predeterminado",
        "recommended_action": "Acción recomendada",
        "partition": "Partición",
        "missing_value": "N/A",
        "severity_critical": "Crítico",
        "severity_high": "Alto",
        "severity_medium": "Medio",
        "severity_low": "Bajo",
    },
    unclassified_status="Sin clasificar",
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


def _collection_evidence_summary(
    evidence: object, catalog: HardeningPresentationCatalog
) -> str | None:
    if not isinstance(evidence, list) or len(evidence) < _COLLECTION_SUMMARY_THRESHOLD:
        return None
    if not all(
        isinstance(group, dict)
        and isinstance(group.get("observations", []), list)
        and all(isinstance(observation, dict) for observation in group.get("observations", []))
        for group in evidence
    ):
        logger.warning("No se puede resumir una evidencia estructurada malformada.")
        return None

    passed = sum(group.get("matched") is True for group in evidence)
    failed = sum(group.get("matched") is False for group in evidence)
    lines = [catalog.messages["export_evidence_counts"].format(
        total=len(evidence), passed=passed, failed=failed,
        unknown=len(evidence) - passed - failed,
    )]
    fields: dict[str, None] = {}
    missing_fields = 0
    for group in evidence:
        group_fields = [
            field.strip()
            for observation in group.get("observations", [])
            if isinstance((field := observation.get("field")), str) and field.strip()
        ]
        if not group_fields:
            missing_fields += 1
        fields.update(dict.fromkeys(group_fields))
    lines.append(catalog.messages["export_evidence_fields"].format(
        fields=", ".join(fields) or catalog.export_labels["missing_evidence_fields"],
    ))
    if missing_fields:
        lines.append(catalog.messages["export_evidence_missing_fields"].format(
            count=missing_fields,
        ))
    return "\n".join(lines)


def finding_fields(
    finding: AuditFinding | FindingResponse,
    section_name: str | None = None,
    catalog: HardeningPresentationCatalog = DEFAULT_HARDENING_PRESENTATION_CATALOG,
) -> tuple[tuple[str, str], ...]:
    """Fichas Word/PDF con contenido claro generado por una única capa."""
    labels = catalog.export_labels
    details = getattr(finding, "details", None)
    if details is not None and not isinstance(details, dict):
        details = details.model_dump(exclude_unset=True)
    details = details or {}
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
    criterion = finding.expected_value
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
                    status=catalog.status_labels.get(
                        finding.status.value.casefold(), catalog.unclassified_status
                    ),
                    score=finding.compliance_score,
                ),
            ),
            (labels["severity"], severity_labels[finding.severity]),
        ]
    )
    seen_values = {_normalized_field(value) for _, value in fields}
    if same_control_and_criterion:
        seen_values.add(_normalized_field(criterion))
    summary = details.get("summary")
    observed_summary = details.get("finding_translation") or getattr(finding, "reason", None)
    original_evidence = details.get("evidence_summary")
    technical_evidence = _collection_evidence_summary(details.get("evidence"), catalog)
    if technical_evidence:
        if observed_summary and original_evidence and (
            _normalized_field(observed_summary) == _normalized_field(original_evidence)
        ):
            observed_summary = None
    else:
        technical_evidence = original_evidence
    defaulted_fields = getattr(finding, "defaulted_fields", None) or {}
    for label, value in (
        (
            labels["summary"] if summary else labels["observed_result"],
            summary or observed_summary,
        ),
        (labels["technical_evidence"], technical_evidence),
        (labels["risk_purpose"], finding.rule_rationale),
        (
            labels["defaulted_fields"],
            ", ".join(
                f"{field}: {protect_evidence_value(field, str(value))}"
                for field, value in defaulted_fields.items()
            )
            if defaulted_fields
            else None,
        ),
    ):
        _append_presentation_field(fields, label, value, seen_values)
    remediation_cmd = getattr(finding, "remediation_cmd", None)
    if isinstance(remediation_cmd, str):
        remediation_cmd = remediation_cmd.strip() or None
    if remediation_cmd:
        _append_presentation_field(fields, labels["recommended_action"], remediation_cmd, seen_values)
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