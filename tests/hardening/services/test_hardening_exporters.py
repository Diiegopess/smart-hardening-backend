from dataclasses import replace
from datetime import datetime, timezone
from io import BytesIO
from uuid import uuid4

import pytest
from docx import Document
from reportlab.platypus import Paragraph, SimpleDocTemplate, Table

from app.hardening.engine.pipeline import AuditEvaluationPipeline
from app.hardening.engine.evaluator import HardeningEvaluator
from app.hardening.services.rule_resolver import HardeningRuleResolver
from app.hardening.exporters.base import (
    DEFAULT_HARDENING_PRESENTATION_CATALOG,
    finding_fields,
)
from app.hardening.exporters.docx_exporter import DOCXReportExporter
from app.hardening.exporters.pdf_exporter import PDFReportExporter
from app.hardening.models import (
    AuditFinding,
    AuditReport,
    ExecutionType,
    FindingStatus,
    HardeningRule,
    RuleScope,
    RuleSeverity,
)
from app.hardening.schemas import AuditReportExportRequest, FindingDetailsResponse, FindingResponse


@pytest.fixture
def consolidated_report():
    finding = {
        "rule_id": "6f1d3c0e-8a0b-4c1e-9a55-2f7c4c1b0a11",
        "rule_code": "RULE-1",
        "rule_name": "Nombre de la regla",
        "rule_description": "Verifica que la protección esté habilitada.",
        "rule_rationale": "Reduce la exposición al riesgo.",
        "scope": RuleScope.GLOBAL,
        "status": FindingStatus.PASSED,
        "severity": RuleSeverity.MEDIUM,
        "compliance_score": 100,
        "expected_value": "enabled esperado",
        "reason": "Configuración verificada",
        "remediation_cmd": "config system global\n    set protection enable\nend",
    }
    return AuditReportExportRequest(
        id="full_audit_123",
        execution_type=ExecutionType.FULL_STANDARD,
        score=85,
        total_passed=2,
        total_partial=0,
        total_failed=0,
        total_not_applicable=0,
        executed_at=datetime.now(timezone.utc),
        findings=[finding, finding],
        sections=[
            {
                "name": "Chasis Maestro (Global)",
                "score": 100,
                "total_passed": 1,
                "total_partial": 0,
                "total_failed": 0,
                "total_not_applicable": 0,
                "findings": [finding],
            },
            {
                "name": "VDOM: production",
                "score": 70,
                "total_passed": 1,
                "total_partial": 0,
                "total_failed": 0,
                "total_not_applicable": 0,
                "findings": [finding],
            },
        ],
    )


@pytest.mark.unit
@pytest.mark.parametrize("exporter", [DOCXReportExporter, PDFReportExporter])
def test_export_uses_deterministic_templates_and_protected_evidence(
    consolidated_report, pdf_elements, exporter
):
    report = consolidated_report.model_copy(deep=True)
    report.sections = []
    report.findings = report.findings[:1]
    rule = HardeningRule(
        id=uuid4(), code="SECRET-1", name="Control",
        scope=RuleScope.GLOBAL, default_severity=RuleSeverity.HIGH,
        target_entity="system/global",
        rule_spec={
            "checks": [{"field": "password", "operator": "equals", "value": "safe"}],
            "output_template": {
                "failed": {"finding": "Control fallido", "evidence": "{reason}"},
            },
        },
    )
    evaluated = HardeningEvaluator().evaluate_rules(
        [rule], {"system/global": {"results": {"password": "private-secret"}}}
    ).findings[0]
    report.findings[0] = FindingResponse.model_validate(evaluated)
    content = exporter().export(report)
    if exporter is DOCXReportExporter:
        text = "\n".join(p.text for p in Document(BytesIO(content)).paragraphs)
    else:
        assert content.startswith(b"%PDF")
        text = "\n".join(
            element.getPlainText() for element in pdf_elements
            if isinstance(element, Paragraph)
        )
    assert "Control fallido" in text
    assert "Valor protegido" in text
    assert "private-secret" not in text


@pytest.mark.unit
def test_finding_snapshot_preserves_collection_metadata():
    finding = AuditFinding(
        rule_snapshot={"is_collection": True, "rule_spec": {"quantifier": "all"}},
        status=FindingStatus.FAILED, severity=RuleSeverity.HIGH,
        scope=RuleScope.VDOM, compliance_score=50,
    )
    assert FindingResponse.model_validate(finding).is_collection


@pytest.mark.unit
def test_pdf_export_accepts_consolidated_report(consolidated_report):
    content = PDFReportExporter().export(consolidated_report)

    assert content.startswith(b"%PDF")
    assert len(content) > 100


@pytest.mark.unit
def test_docx_export_includes_every_consolidated_section(consolidated_report):
    content = DOCXReportExporter().export(consolidated_report)
    document = Document(BytesIO(content))
    document_text = "\n".join(
        [paragraph.text for paragraph in document.paragraphs]
        + [cell.text for table in document.tables for row in table.rows for cell in row.cells]
    )

    assert "Chasis Maestro (Global)" in document_text
    assert "VDOM: production" in document_text
    assert document_text.count("RULE-1") == 2
    assert document.tables == []
    expected_labels = [label for label, _ in finding_fields(consolidated_report.findings[0])]
    for label in expected_labels:
        assert document_text.count(f"{label}:") == 2
    assert "Control: Verifica que la protección esté habilitada." in document_text
    assert "Justificación:" not in document_text
    paragraphs = [paragraph.text for paragraph in document.paragraphs]
    assert "Riesgo / propósito: Reduce la exposición al riesgo." in document_text
    assert "Severidad: Medio" in document_text
    assert "Estado: Cumple (100.0%)" in document_text
    assert "Criterio de cumplimiento: Habilitado esperado" in document_text
    assert "Evidencia técnica: Configuración verificada" in document_text
    assert "Habilitado" in document_text
    assert "Acción recomendada: config system global\n    set protection enable\nend" in document_text


@pytest.mark.unit
@pytest.mark.parametrize("exporter", [DOCXReportExporter, PDFReportExporter])
def test_exporter_uses_injected_presentation_catalog(
    consolidated_report, pdf_elements, exporter
):
    base = DEFAULT_HARDENING_PRESENTATION_CATALOG
    labels = dict(base.export_labels)
    labels["report_title"] = "Informe ejecutivo"
    labels["status"] = "Resultado"
    statuses = dict(base.status_labels)
    statuses["passed"] = "Aprobado"
    catalog = replace(base, export_labels=labels, status_labels=statuses)
    report = consolidated_report.model_copy(deep=True)
    report.sections = []
    report.findings = report.findings[:1]

    content = exporter(catalog).export(report)
    if exporter is DOCXReportExporter:
        paragraphs = [
            paragraph.text for paragraph in Document(BytesIO(content)).paragraphs
        ]
    else:
        paragraphs = [
            element.getPlainText()
            for element in pdf_elements
            if isinstance(element, Paragraph)
        ]

    assert "Informe ejecutivo" in paragraphs
    assert "Resultado: Aprobado (100.0%)" in paragraphs


@pytest.mark.unit
def test_pdf_summary_has_only_deterministic_states(consolidated_report, pdf_elements):
    report = consolidated_report

    PDFReportExporter().export(report)

    summary_table = next(element for element in pdf_elements if isinstance(element, Table))
    summary_rows = [
        [
            (cell[0] if isinstance(cell, (list, tuple)) else cell).getPlainText()
            for cell in row
        ]
        for row in summary_table._cellvalues
    ]
    assert summary_rows[0] == [
        "Puntaje de Cumplimiento",
        "Aprobadas",
        "Parciales",
        "Fallidas",
        "No Aplica",
    ]
    assert len(summary_rows[1]) == 5


@pytest.mark.unit
@pytest.mark.parametrize("exporter", [DOCXReportExporter, PDFReportExporter])
def test_export_displays_partial_status_and_totals(consolidated_report, pdf_elements, exporter):
    report = consolidated_report.model_copy(deep=True)
    partial = report.findings[0].model_copy(update={
        "status": FindingStatus.PARTIAL, "compliance_score": 87.5,
    })
    report.total_partial = 1
    report.sections[0].total_partial = 1
    report.sections[0].findings = [partial]
    content = exporter().export(report)
    if exporter is DOCXReportExporter:
        text = "\n".join(p.text for p in Document(BytesIO(content)).paragraphs)
    else:
        text = "\n".join(
            element.getPlainText() for element in pdf_elements if isinstance(element, Paragraph)
        )
    assert "Parcial (87.5%)" in text
    assert "Parciales: 1" in text


@pytest.mark.unit
def test_export_preserves_a_failed_score_just_below_threshold(consolidated_report):
    score = 7000 * 100.0 / 20001
    finding = consolidated_report.findings[0].model_copy(update={
        "status": FindingStatus.FAILED, "compliance_score": score,
    })
    fields = dict(finding_fields(finding))
    assert fields["Estado"] == f"No cumple ({score}%)"


@pytest.mark.unit
@pytest.mark.parametrize("exporter", [DOCXReportExporter, PDFReportExporter])
@pytest.mark.parametrize("with_sections", [False, True])
def test_export_orders_rules_by_natural_rule_code(
    consolidated_report, pdf_elements, exporter, with_sections
):
    report = consolidated_report.model_copy(deep=True)
    findings = [
        report.findings[0].model_copy(update={"rule_code": code})
        for code in ("CIS-1.10", "CIS-1.2", "CIS-1.1")
    ]
    if with_sections:
        report.findings = []
        report.sections = [
            report.sections[0].model_copy(update={"findings": findings})
        ]
    else:
        report.sections = []
        report.findings = findings

    content = exporter().export(report)
    if exporter is DOCXReportExporter:
        document = Document(BytesIO(content))
        paragraphs = [paragraph.text for paragraph in document.paragraphs]
    else:
        assert content.startswith(b"%PDF")
        paragraphs = [
            element.getPlainText()
            for element in pdf_elements
            if isinstance(element, Paragraph)
        ]

    rule_positions = [
        paragraphs.index(f"Regla ID: {code}")
        for code in ("CIS-1.1", "CIS-1.2", "CIS-1.10")
    ]
    assert rule_positions == sorted(rule_positions)


@pytest.mark.unit
@pytest.mark.parametrize("exporter", [DOCXReportExporter, PDFReportExporter])
def test_export_orders_findings_across_scopes(consolidated_report, pdf_elements, exporter):
    report = consolidated_report.model_copy(deep=True)
    template = report.findings[0]

    def finding(code, partition_name=None):
        return template.model_copy(update={
            "rule_code": code,
            "partition_name": partition_name,
            "scope": RuleScope.VDOM if partition_name else RuleScope.GLOBAL,
        })

    report.sections = [
        report.sections[0].model_copy(update={
            "findings": [finding("1.10"), finding("1.1"), finding("1.3")],
        }),
        report.sections[1].model_copy(update={
            "findings": [finding("1.3", "production"), finding("1.2", "production")],
        }),
        report.sections[1].model_copy(update={
            "name": "VDOM: staging",
            "findings": [finding("1.2", "staging"), finding("1.2")],
        }),
    ]

    content = exporter().export(report)
    if exporter is DOCXReportExporter:
        paragraphs = [paragraph.text for paragraph in Document(BytesIO(content)).paragraphs]
    else:
        assert content.startswith(b"%PDF")
        paragraphs = [
            element.getPlainText()
            for element in pdf_elements if isinstance(element, Paragraph)
        ]

    rule_indexes = [
        index for index, text in enumerate(paragraphs) if text.startswith("Regla ID: ")
    ]
    assert [paragraphs[index] for index in rule_indexes] == [
        "Regla ID: 1.1",
        "Regla ID: 1.2",
        "Regla ID: 1.2",
        "Regla ID: 1.2",
        "Regla ID: 1.3",
        "Regla ID: 1.3",
        "Regla ID: 1.10",
    ]
    assert [paragraphs[index + 3] for index in rule_indexes] == [
        "Ámbito: Chasis Maestro (Global)",
        "Ámbito: VDOM: production",
        "Ámbito: VDOM: staging",
        "Ámbito: VDOM: staging",
        "Ámbito: Chasis Maestro (Global)",
        "Ámbito: VDOM: production",
        "Ámbito: Chasis Maestro (Global)",
    ]
    for section in report.sections:
        assert section.name in paragraphs


@pytest.fixture
def pdf_elements(monkeypatch):
    elements = []
    original_build = SimpleDocTemplate.build

    def capture_build(document, flowables, *args, **kwargs):
        elements.extend(flowables)
        return original_build(document, flowables, *args, **kwargs)

    monkeypatch.setattr(SimpleDocTemplate, "build", capture_build)
    return elements


@pytest.mark.unit
def test_pdf_uses_fields_once_per_rule_without_a_findings_table(consolidated_report, pdf_elements):
    content = PDFReportExporter().export(consolidated_report)
    paragraphs = [
        element.getPlainText().replace("\xa0", " ")
        for element in pdf_elements if isinstance(element, Paragraph)
    ]

    assert content.startswith(b"%PDF")
    assert sum(isinstance(element, Table) for element in pdf_elements) == 1  # Solo el resumen.
    document_text = "\n".join(paragraphs)
    assert "Estado: Cumple (100.0%)" in document_text
    assert "Criterio de cumplimiento: Habilitado esperado" in document_text
    assert any(text.startswith("Evidencia técnica: Configuración verificada") for text in paragraphs)
    assert "Habilitado" in document_text
    starts = [index for index, text in enumerate(paragraphs) if text == "Regla ID: RULE-1"]
    assert len(starts) == len(consolidated_report.sections)
    for section, start in zip(consolidated_report.sections, starts):
        expected = [
            f"{label}: {value}".replace("\n", "")
            for label, value in finding_fields(section.findings[0], section.name)
        ]
        assert paragraphs[start:start + len(expected)] == expected
        assert expected.count(f"Riesgo / propósito: {section.findings[0].rule_rationale}") == 1


@pytest.mark.unit
@pytest.mark.parametrize("exporter", [DOCXReportExporter, PDFReportExporter])
@pytest.mark.parametrize("rationale", ["Protege <datos> & servicios", None, "", "   "])
def test_export_rationale_is_included_once_in_its_labeled_field(
    consolidated_report, pdf_elements, exporter, rationale
):
    report = consolidated_report.model_copy(deep=True)
    report.sections = []
    report.findings = report.findings[:1]
    report.findings[0].rule_rationale = rationale
    report.findings[0].rationale = rationale
    content = exporter().export(report)
    if exporter is DOCXReportExporter:
        paragraphs = [paragraph.text for paragraph in Document(BytesIO(content)).paragraphs]
    else:
        paragraphs = [
            element.getPlainText()
            for element in pdf_elements if isinstance(element, Paragraph)
        ]
    if rationale and rationale.strip():
        assert paragraphs.count(f"Riesgo / propósito: {rationale}") == 1
    else:
        assert not any(text.startswith("Riesgo / propósito:") for text in paragraphs)
    assert not any(text == rationale for text in paragraphs if rationale)


@pytest.mark.unit
@pytest.mark.parametrize("exporter", [DOCXReportExporter, PDFReportExporter])
def test_export_does_not_repeat_observed_value_as_technical_evidence(
    consolidated_report, pdf_elements, exporter
):
    report = consolidated_report.model_copy(deep=True)
    report.sections = []
    report.findings = report.findings[:1]
    finding = report.findings[0]
    finding.reason = None
    finding.observed_summary = None
    finding.technical_evidence = None
    finding.raw_evidence = None

    content = exporter().export(report)
    if exporter is DOCXReportExporter:
        paragraphs = [paragraph.text for paragraph in Document(BytesIO(content)).paragraphs]
    else:
        paragraphs = [
            element.getPlainText()
            for element in pdf_elements if isinstance(element, Paragraph)
        ]

    assert not any(text.startswith("Resultado observado:") for text in paragraphs)
    assert "Evidencia técnica: Habilitado" in paragraphs


@pytest.mark.unit
@pytest.mark.parametrize("exporter", [DOCXReportExporter, PDFReportExporter])
def test_export_formats_structured_evidence_without_expected_values(
    consolidated_report, pdf_elements, exporter
):
    report = consolidated_report.model_copy(deep=True)
    report.sections = []
    report.findings = report.findings[:1]
    finding = report.findings[0]
    finding.details = {
        "evidence": [
            {
                "observations": [
                    {
                        "field": "status",
                        "observed": "disable",
                        "expected": "enable",
                        "matched": False,
                    }
                ]
            },
            {
                "observations": [
                    {
                        "field": "status",
                        "observed": "disable",
                        "expected": "Distinto de activo",
                        "matched": False,
                    }
                ]
            },
        ]
    }

    content = exporter().export(report)
    if exporter is DOCXReportExporter:
        paragraphs = [
            paragraph.text for paragraph in Document(BytesIO(content)).paragraphs
        ]
    else:
        paragraphs = [
            element.getPlainText()
            for element in pdf_elements
            if isinstance(element, Paragraph)
        ]
    evidence = next(
        text for text in paragraphs if text.startswith("Evidencia técnica:")
    )

    assert "Estado: Deshabilitado" in evidence
    assert "Esperado:" not in evidence
    assert "Distinto de activo" not in evidence
    assert evidence.count("Estado: Deshabilitado") == 1
    assert "coincide" not in evidence.lower()
    assert "Encontrado:" not in evidence


@pytest.mark.unit
@pytest.mark.parametrize("exporter", [DOCXReportExporter, PDFReportExporter])
@pytest.mark.parametrize("is_collection", [False, True])
def test_export_removes_expected_lines_from_legacy_evidence(
    consolidated_report, pdf_elements, exporter, is_collection
):
    report = consolidated_report.model_copy(deep=True)
    report.sections = []
    report.findings = report.findings[:1]
    finding = report.findings[0]
    finding.is_collection = is_collection
    finding.details = None
    finding.technical_evidence = "Perfil: readonly\nEsperado: super_admin"

    content = exporter().export(report)
    if exporter is DOCXReportExporter:
        paragraphs = [paragraph.text for paragraph in Document(BytesIO(content)).paragraphs]
    else:
        paragraphs = [
            element.getPlainText()
            for element in pdf_elements if isinstance(element, Paragraph)
        ]
    evidence = next(text for text in paragraphs if text.startswith("Evidencia técnica:"))
    assert "Perfil: readonly" in evidence
    assert "Esperado:" not in evidence
    assert "super_admin" not in evidence
    assert any(text.startswith("Criterio de cumplimiento:") for text in paragraphs)


@pytest.mark.unit
@pytest.mark.parametrize("exporter", [DOCXReportExporter, PDFReportExporter])
def test_export_protects_sensitive_structured_observations(
    consolidated_report, pdf_elements, exporter
):
    report = consolidated_report.model_copy(deep=True)
    report.sections = []
    report.findings = report.findings[:1]
    finding = report.findings[0]
    finding.is_collection = True
    finding.details = {
        "evidence": [{
            "subject": "admin-a",
            "subject_label": "name",
            "observations": [{
                "field": "password",
                "observed": "synthetic-secret",
                "matched": False,
            }],
        }],
    }

    content = exporter().export(report)
    if exporter is DOCXReportExporter:
        paragraphs = [paragraph.text for paragraph in Document(BytesIO(content)).paragraphs]
    else:
        paragraphs = [
            element.getPlainText()
            for element in pdf_elements if isinstance(element, Paragraph)
        ]
    assert "Valor protegido" in "\n".join(paragraphs)
    assert "synthetic-secret" not in "\n".join(paragraphs)


@pytest.mark.unit
@pytest.mark.parametrize("exporter", [DOCXReportExporter, PDFReportExporter])
def test_export_preserves_long_multiline_text_and_markup(
    consolidated_report, pdf_elements, exporter
):
    report = consolidated_report.model_copy(deep=True)
    report.sections = []
    report.findings = report.findings[:1]
    finding = report.findings[0]
    finding.details = FindingDetailsResponse(finding_translation="EVIDENCIA_EXPORTADA")
    finding.expected_value = ("<valor> & esperado extenso\n" * 250) + "FIN_ESPERADO"
    finding.compliance_criterion = finding.expected_value
    finding.remediation_cmd = ("    set protection enable\n" * 250) + "FIN_REMEDIACION"
    finding.remediation = None

    content = exporter().export(report)

    if exporter is DOCXReportExporter:
        document = Document(BytesIO(content))
        paragraphs = [paragraph.text for paragraph in document.paragraphs]
        text = "\n".join(paragraphs)
        assert f"Criterio de cumplimiento: {finding.expected_value}" in text
        assert "Acción recomendada:" in text
        assert "FIN_REMEDIACION" in text
    else:
        assert content.startswith(b"%PDF")
        text = "\n".join(
            element.getPlainText() for element in pdf_elements if isinstance(element, Paragraph)
        )
        assert "<valor> & esperado extenso" in text
        assert text.count("<valor> & esperado extenso") == 250
        assert "FIN_ESPERADO" in text
        assert "FIN_REMEDIACION" in text
        assert "Texto truncado" not in text
    assert "EVIDENCIA_EXPORTADA" in text
    assert "Configuración verificada" in text


@pytest.mark.unit
@pytest.mark.parametrize(
    ("status", "label", "score"),
    [
        (FindingStatus.PASSED, "Cumple", 100),
        (FindingStatus.FAILED, "No cumple", 25),
        (FindingStatus.NOT_APPLICABLE, "No aplica", 0),
    ],
)
def test_finding_fields_translate_status_and_separate_remediation(status, label, score):
    finding = FindingResponse(
        rule_id=None,
        rule_code="HISTORICAL-1",
        rule_name="Nombre histórico",
        scope=RuleScope.VDOM,
        partition_name="production",
        status=status,
        severity=RuleSeverity.HIGH,
        compliance_score=score,
        remediation_cmd="set protection enable",
    )

    assert finding_fields(finding) == (
        ("Regla ID", "HISTORICAL-1"),
        ("Control", "Nombre histórico"),
        ("Ámbito", "VDOM: production"),
        ("Estado", f"{label} ({score:.1f}%)"),
        ("Severidad", "Alto"),
        ("Acción recomendada", "set protection enable"),
    )


@pytest.mark.unit
@pytest.mark.parametrize("exporter", [DOCXReportExporter, PDFReportExporter])
def test_export_persisted_report_reads_description_from_snapshot(exporter, pdf_elements):
    finding = AuditFinding(
        rule_id=None,
        rule_snapshot={
            "id": "LEGACY-1", "name": "Nombre", "description": "Descripción histórica",
            "condition": {"rationale": "Justificación histórica"},
        },
        scope=RuleScope.GLOBAL,
        status=FindingStatus.FAILED,
        severity=RuleSeverity.HIGH,
        compliance_score=0,
        details={"evidence_summary": "disabled"},
        remediation_cmd="set protection enable",
    )
    report = AuditReport(
        id=uuid4(),
        executed_at=datetime.now(timezone.utc),
        score=0,
        total_passed=0,
        total_failed=1,
        total_not_applicable=0,
        findings=[finding],
    )
    response = FindingResponse.model_validate(finding)
    assert response.rule_description == "Descripción histórica"
    assert response.rule_rationale == "Justificación histórica"
    assert finding_fields(response) == finding_fields(finding)

    content = exporter().export(report)
    if exporter is DOCXReportExporter:
        paragraphs = [paragraph.text for paragraph in Document(BytesIO(content)).paragraphs]
    else:
        assert content.startswith(b"%PDF")
        paragraphs = [
            element.getPlainText() for element in pdf_elements if isinstance(element, Paragraph)
        ]
    assert "Regla ID: LEGACY-1" in paragraphs
    assert "Control: Descripción histórica" in paragraphs
    assert "Riesgo / propósito: Justificación histórica" in paragraphs
    assert "Estado: No cumple (0.0%)" in paragraphs
    assert not any(text.startswith("Criterio de cumplimiento:") for text in paragraphs)
    assert "Evidencia técnica: Deshabilitado" in paragraphs
    assert "Severidad: Alto" in paragraphs


@pytest.mark.unit
@pytest.mark.parametrize("exporter", [DOCXReportExporter, PDFReportExporter])
@pytest.mark.parametrize(
    ("severity", "label"),
    [
        (RuleSeverity.CRITICAL, "Crítico"),
        (RuleSeverity.HIGH, "Alto"),
        (RuleSeverity.MEDIUM, "Medio"),
        (RuleSeverity.LOW, "Bajo"),
    ],
)
def test_export_includes_finding_severity(consolidated_report, pdf_elements, exporter, severity, label):
    report = consolidated_report.model_copy(deep=True)
    report.sections = []
    report.findings = report.findings[:1]
    report.findings[0].severity = severity

    content = exporter().export(report)
    if exporter is DOCXReportExporter:
        paragraphs = [paragraph.text for paragraph in Document(BytesIO(content)).paragraphs]
    else:
        assert content.startswith(b"%PDF")
        paragraphs = [
            element.getPlainText() for element in pdf_elements if isinstance(element, Paragraph)
        ]
    assert f"Severidad: {label}" in paragraphs


@pytest.mark.unit
def test_finding_fields_missing_metadata_uses_uuid_and_na():
    rule_id = uuid4()
    finding = FindingResponse(
        rule_id=rule_id,
        status=FindingStatus.PASSED,
        severity=RuleSeverity.LOW,
        compliance_score=100,
    )
    assert finding_fields(finding) == (
        ("Regla ID", str(rule_id)),
        ("Control", "N/A"),
        ("Ámbito", "N/A"),
        ("Estado", "Cumple (100.0%)"),
        ("Severidad", "Bajo"),
    )


@pytest.mark.unit
def test_finding_fields_keeps_a_specific_observed_summary():
    finding = FindingResponse(
        rule_code="OBSERVED-1",
        rule_name="Control",
        status=FindingStatus.FAILED,
        severity=RuleSeverity.HIGH,
        compliance_score=0,
        observed_summary="La interfaz WAN todavía permite acceso por HTTP.",
    )

    fields = dict(finding_fields(finding))

    assert fields["Resultado observado"] == (
        "La interfaz WAN todavía permite acceso por HTTP."
    )


@pytest.mark.unit
@pytest.mark.parametrize("exporter", [DOCXReportExporter, PDFReportExporter])
def test_export_uses_rule_summary_separately_from_technical_evidence(
    consolidated_report, exporter,
):
    finding = consolidated_report.findings[0]
    finding.details = {
        "summary": "Política de acceso remoto restringida.",
        "finding_translation": "Resultado legado.",
        "evidence_summary": "Acceso permitido solo desde la red administrativa.",
    }

    fields = dict(finding_fields(finding))

    assert fields["Resumen del control"] == "Política de acceso remoto restringida."
    assert "Resultado observado" not in fields
    assert fields["Evidencia técnica"] == (
        "Acceso permitido solo desde la red administrativa."
    )
    assert exporter().export(consolidated_report)


@pytest.mark.unit
def test_incompatible_rule_keeps_export_metadata(monkeypatch):
    pipeline = AuditEvaluationPipeline()
    rule = HardeningRule(
        id=uuid4(),
        code="INCOMPATIBLE-1",
        name="Nombre",
        description="Descripción de la regla incompatible",
        scope=RuleScope.GLOBAL,
        default_severity=RuleSeverity.MEDIUM,
        compatibility={},
    )
    monkeypatch.setattr(
        pipeline.compatibility, "get_incompatibility_reason",
        lambda *args: "Firmware incompatible",
    )
    applicable, findings = pipeline.filter_rules([rule], "7.4.2", {}, True)

    assert applicable == []
    response = FindingResponse.model_validate(findings[0])
    assert response.rule_description == rule.description
    assert response.scope == rule.scope
    fields = dict(finding_fields(response))
    assert fields.get("Criterio de cumplimiento") == response.expected_value
    assert fields["Estado"] == "No aplica (100.0%)"
    assert "Firmware incompatible" in fields["Evidencia técnica"]


@pytest.mark.unit
@pytest.mark.parametrize("exporter", [DOCXReportExporter, PDFReportExporter])
@pytest.mark.parametrize("status", list(FindingStatus))
def test_collection_evidence_includes_observed_elements(consolidated_report, pdf_elements, exporter, status):
    report = consolidated_report.model_copy(deep=True)
    report.sections = []
    report.findings = report.findings[:1]
    finding = report.findings[0]
    finding.is_collection = True
    finding.status = status
    finding.reason = "RAZON_DETALLADA"
    finding.details = {
        "evidence": [
            {
                "subject": f"item-{index}",
                "subject_label": "Elemento",
                "observations": [
                    {
                        "field": "status",
                        "observed": "disable",
                        "expected": "enable",
                        "matched": False,
                    }
                ],
            }
            for index in range(120)
        ]
    }

    content = exporter().export(report)
    if exporter is DOCXReportExporter:
        paragraphs = [paragraph.text for paragraph in Document(BytesIO(content)).paragraphs]
    else:
        assert content.startswith(b"%PDF")
        paragraphs = [
            element.getPlainText().replace("\xa0", " ")
            for element in pdf_elements if isinstance(element, Paragraph)
        ]
    evidence = next(text for text in paragraphs if text.startswith("Evidencia técnica:"))
    formatted = f"Evidencia técnica: {dict(finding_fields(finding))['Evidencia técnica']}"
    assert evidence == (formatted if exporter is DOCXReportExporter else formatted.replace("\n", ""))
    assert "Elemento item-0:" in evidence
    assert "Elemento item-119:" in evidence
    assert evidence.count("Estado: Deshabilitado") == 120
    assert "Esperado:" not in evidence
    assert "DETALLE_ELEMENTO" not in "\n".join(paragraphs)
    assert "RAZON_DETALLADA" not in "\n".join(paragraphs)
    assert "Criterio de cumplimiento: Habilitado esperado" in paragraphs


@pytest.mark.unit
@pytest.mark.parametrize("spec_key", ["rule_spec", "condition"])
def test_historical_collection_metadata_survives_deleted_rule(spec_key):
    finding = AuditFinding(
        rule_snapshot={spec_key: {"type": "collection"}},
        status=FindingStatus.FAILED,
        severity=RuleSeverity.HIGH,
        scope=RuleScope.VDOM,
        compliance_score=50,
        details={"evidence_summary": "DETALLE_ELEMENTO"},
    )
    response = FindingResponse.model_validate(finding)
    assert finding.is_collection is True
    assert response.is_collection is True
    assert finding_fields(response) == finding_fields(finding)
    assert "DETALLE_ELEMENTO" in dict(finding_fields(finding))["Evidencia técnica"]


@pytest.mark.unit
@pytest.mark.parametrize("as_dict", [True, False])
def test_evaluated_collection_metadata_reaches_export(as_dict):
    rule = HardeningRule(
        id=uuid4(),
        code="COLLECTION-1",
        name="Colección",
        scope=RuleScope.VDOM,
        default_severity=RuleSeverity.HIGH,
        target_entity="firewall/policy",
        rule_spec={
            "type": "collection",
            "checks": [{"field": "service", "operator": "not_empty"}],
        },
    )
    data = HardeningEvaluator().evaluate_rules(
        [rule.to_snapshot() if as_dict else rule],
        {"firewall/policy": {"results": [{"name": "policy-1", "service": "HTTPS"}]}},
    )
    response = FindingResponse.model_validate(data.findings[0])
    assert response.is_collection is True
    assert "policy-1" in dict(finding_fields(response))["Evidencia técnica"]
    assert HardeningRuleResolver.not_applicable(rule, "Incompatible")["is_collection"] is True


@pytest.mark.unit
def test_incompatible_collection_keeps_metadata(monkeypatch):
    pipeline = AuditEvaluationPipeline()
    rule = HardeningRule(
        id=uuid4(),
        code="COLLECTION-NA",
        scope=RuleScope.GLOBAL,
        default_severity=RuleSeverity.HIGH,
        rule_spec={"type": "collection", "rationale": "Motivo de incompatibilidad"},
    )
    monkeypatch.setattr(
        pipeline.compatibility, "get_incompatibility_reason", lambda *args: "Incompatible",
    )
    _, findings = pipeline.filter_rules([rule], "7.4.2", {}, True)
    response = FindingResponse.model_validate(findings[0])
    assert response.is_collection is True
    assert response.rule_rationale == "Motivo de incompatibilidad"


@pytest.mark.unit
@pytest.mark.parametrize("exporter", [DOCXReportExporter, PDFReportExporter])
def test_export_summarizes_large_structured_evidence_without_mutation(
    consolidated_report, pdf_elements, exporter
):
    report = consolidated_report.model_copy(deep=True)
    report.sections = []
    report.findings = report.findings[:1]
    finding = report.findings[0]
    finding.details = FindingDetailsResponse.model_validate({
        "finding_translation": "Resultado de la evaluación",
        "evidence_summary": "CONFIGURACION_COMPLETA",
        "evidence": [
            {
                "subject": f"policy-{index}",
                "matched": True if index < 5 else False if index < 9 else None,
                "observations": [
                    {"field": "service", "observed": "VALOR_PRIVADO"},
                    {"field": "action", "observed": "VALOR_PRIVADO"},
                    *([{"field": "logtraffic"}] if index == 8 else []),
                ] if index != 9 else [],
            }
            for index in range(10)
        ],
    })
    original = report.model_dump()

    content = exporter().export(report)
    if exporter is DOCXReportExporter:
        text = "\n".join(p.text for p in Document(BytesIO(content)).paragraphs)
    else:
        assert content.startswith(b"%PDF")
        text = "\n".join(
            element.getPlainText() for element in pdf_elements
            if isinstance(element, Paragraph)
        )

    assert "Objetos evaluados: 10 | Cumplen: 5 | No cumplen: 4 | Sin resultado: 1" in text
    assert "Campos evaluados: service, action, logtraffic" in text
    assert "Objetos sin información de campos: 1" in text
    assert "policy-" not in text
    assert "CONFIGURACION_COMPLETA" not in text
    assert "VALOR_PRIVADO" not in text
    assert report.model_dump() == original


@pytest.mark.unit
@pytest.mark.parametrize("count", [0, 9])
def test_export_preserves_original_evidence_below_summary_threshold(count, consolidated_report):
    finding = consolidated_report.findings[0].model_copy(update={
        "details": {
            "evidence_summary": "CONFIGURACION_COMPLETA",
            "evidence": [{"subject": str(i), "matched": False} for i in range(count)],
        },
    })
    assert dict(finding_fields(finding))["Evidencia técnica"] == "CONFIGURACION_COMPLETA"


@pytest.mark.unit
def test_export_handles_large_persisted_evidence_without_identity_or_status(consolidated_report):
    finding = consolidated_report.findings[0].model_copy(update={
        "details": {
            "evidence": [{"observations": [{"field": "status"}]} for _ in range(10)],
        },
    })
    evidence = dict(finding_fields(finding))["Evidencia técnica"]
    assert "Objetos evaluados: 10 | Cumplen: 0 | No cumplen: 0 | Sin resultado: 10" in evidence
    assert "Campos evaluados: status" in evidence
    assert evidence.count("status") == 1


@pytest.mark.unit
def test_export_preserves_historical_evidence_when_structured_data_is_missing(consolidated_report):
    finding = consolidated_report.findings[0].model_copy(update={
        "details": {"evidence_summary": "EVIDENCIA_HISTORICA"},
    })
    assert dict(finding_fields(finding))["Evidencia técnica"] == "EVIDENCIA_HISTORICA"


@pytest.mark.unit
@pytest.mark.parametrize("quantifier", ["all", "any"])
def test_export_summarizes_real_engine_collection(quantifier):
    rule = {
        "code": "POLICIES",
        "name": "Políticas",
        "scope": RuleScope.VDOM,
        "target_entity": "firewall/policy",
        "rule_spec": {
            "quantifier": quantifier,
            "checks": [
                {"field": "action", "operator": "equals", "value": "accept"},
                {"field": "service", "operator": "equals", "value": "HTTPS"},
            ],
        },
    }
    policies = [
        {"name": f"policy-{i}", "action": "accept" if i < 6 else "deny", "service": "HTTPS"}
        for i in range(10)
    ]
    evaluated = HardeningEvaluator().evaluate_rules(
        [rule], {"firewall/policy": {"results": policies}}
    ).findings[0]
    finding = FindingResponse.model_validate(evaluated)
    evidence = dict(finding_fields(finding))["Evidencia técnica"]

    assert "Objetos evaluados: 10 | Cumplen: 6 | No cumplen: 4 | Sin resultado: 0" in evidence
    assert "Campos evaluados: action, service" in evidence
    assert "policy-" not in evidence
    assert finding.details is not None
    assert finding.details.evidence_summary != evidence


@pytest.mark.unit
def test_export_preserves_text_for_malformed_structured_evidence(consolidated_report, caplog):
    finding = consolidated_report.findings[0].model_copy(update={
        "details": {
            "evidence_summary": "EVIDENCIA_ORIGINAL",
            "evidence": [{"observations": None}] * 10,
        },
    })
    assert dict(finding_fields(finding))["Evidencia técnica"] == "EVIDENCIA_ORIGINAL"
    assert "evidencia estructurada malformada" in caplog.text


@pytest.mark.unit
def test_export_does_not_repeat_long_evidence_as_observed_result(consolidated_report):
    finding = consolidated_report.findings[0].model_copy(update={
        "reason": "EVIDENCIA_COMPLETA",
        "details": {
            "evidence_summary": "EVIDENCIA_COMPLETA",
            "evidence": [
                {"subject": "secret-subject", "subject_label": "password", "matched": True}
                for _ in range(10)
            ],
        },
    })
    fields = dict(finding_fields(finding))
    assert "Resultado observado" not in fields
    assert "EVIDENCIA_COMPLETA" not in fields.values()
    assert "secret-subject" not in fields["Evidencia técnica"]
    assert "Campos evaluados: Sin campos disponibles" in fields["Evidencia técnica"]


@pytest.mark.unit
def test_pdf_keeps_large_collection_summary_compact(consolidated_report, pdf_elements):
    report = consolidated_report.model_copy(deep=True)
    report.sections = []
    report.findings = report.findings[:1]
    report.findings[0].details = FindingDetailsResponse.model_validate({
        "evidence": [
            {"subject": f"policy-{i}", "matched": False, "observations": [{"field": "service"}]}
            for i in range(300)
        ],
    })
    assert PDFReportExporter().export(report).startswith(b"%PDF")
    text = "\n".join(
        element.getPlainText() for element in pdf_elements if isinstance(element, Paragraph)
    )
    assert "Objetos evaluados: 300 | Cumplen: 0 | No cumplen: 300 | Sin resultado: 0" in text
    assert "Campos evaluados: service" in text
    assert "policy-" not in text


@pytest.mark.unit
@pytest.mark.parametrize("as_dict", [True, False])
def test_evaluated_rationale_reaches_export(as_dict):
    rule = HardeningRule(
        id=uuid4(), code="RATIONALE-1", name="Nombre", scope=RuleScope.GLOBAL,
        default_severity=RuleSeverity.HIGH, target_entity="system/global",
        rule_spec={"type": "collection", "rationale": "Protege el sistema", "checks": []},
    )
    result = HardeningEvaluator().evaluate_rules(
        [rule.to_snapshot() if as_dict else rule], {"system/global": {}}
    )
    response = FindingResponse.model_validate(result.findings[0])
    assert response.rule_rationale == "Protege el sistema"
    assert HardeningRuleResolver.not_applicable(rule, "Incompatible")["rule_rationale"] == (
        "Protege el sistema"
    )


@pytest.mark.unit
@pytest.mark.parametrize("snapshot", [
    {"rationale": "Motivo original"},
    {"rule_spec": {"rationale": "Motivo original"}},
    {"condition": {"rationale": "Motivo original"}},
])
def test_rationale_survives_deleted_rule(snapshot):
    finding = AuditFinding(
        rule_snapshot=snapshot, scope=RuleScope.GLOBAL, status=FindingStatus.PASSED,
        severity=RuleSeverity.LOW, compliance_score=100,
    )
    response = FindingResponse.model_validate(finding)
    assert response.rule_rationale == "Motivo original"
    assert finding.rule_rationale == "Motivo original"


@pytest.mark.unit
@pytest.mark.parametrize("metadata", [
    {"rationale": "Motivo del catálogo"},
    {"condition": {"type": "collection", "checks": [], "rationale": "Motivo del catálogo"}},
])
def test_evaluator_accepts_catalog_rationale(metadata):
    rule = {
        "id": str(uuid4()), "code": "CATALOG-1", "scope": RuleScope.GLOBAL,
        "target_entity": "system/global", **metadata,
    }
    result = HardeningEvaluator().evaluate_rules([rule], {"system/global": {}})
    response = FindingResponse.model_validate(result.findings[0])
    assert response.rule_rationale == "Motivo del catálogo"
