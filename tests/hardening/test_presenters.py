from types import SimpleNamespace

import pytest

from app.hardening.models import AuditFinding, FindingStatus, RuleScope, RuleSeverity
from app.hardening.exporters.base import finding_fields
from app.hardening.presentation.presenters import (
    normalize_fortios_text,
    present_finding,
)
from app.hardening.schemas import FindingResponse


@pytest.mark.unit
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("enable", "Habilitado"),
        ("disable", "Deshabilitado"),
        ("0.0.0.0", "No configurado"),
        ("allowaccess", "Métodos de administración permitidos"),
        ("intrazone", "Tráfico entre zonas internas"),
        ("Disabled; enablement; PRE-LOGIN-BANNER", "Deshabilitado; enablement; Mensaje previo al inicio de sesión"),
        ("enable.", "Habilitado."),
        ("10.0.0.0", "10.0.0.0"),
    ],
)
def test_normalize_fortios_terms(raw, expected):
    assert normalize_fortios_text(raw) == expected


@pytest.mark.unit
def test_present_finding_separates_readable_and_technical_fields():
    finding = SimpleNamespace(
        status=FindingStatus.FAILED,
        compliance_score=25,
        current_value="status: disable",
        expected_value="status: enable",
        reason="La protección está deshabilitada",
        technical_evidence="No disponible",
        raw_evidence=None,
        details=None,
        observed_summary=None,
        compliance_criterion=None,
        finding_explanation=None,
        rationale="Evita acceso administrativo no autorizado",
        remediation="config system global\n set protection enable",
        remediation_cmd="config system global\n set protection enable",
        rule_rationale=None,
    )

    presented = present_finding(finding)

    assert "No cumple" in presented["observed_summary"]
    assert "Habilitado" in presented["compliance_criterion"]
    assert presented["finding_explanation"] is None
    assert presented["rationale"] == "Evita acceso administrativo no autorizado"
    assert "Deshabilitado" in presented["technical_evidence"]
    assert presented["remediation"].startswith("config system global")


@pytest.mark.unit
def test_present_finding_uses_current_value_as_evidence_without_repeating_it():
    finding = SimpleNamespace(
        status=FindingStatus.FAILED,
        compliance_score=0,
        current_value="Fallo en campo allowaccess\nValor actual: https",
        expected_value="ssh https",
        reason=None,
        technical_evidence="No disponible",
        raw_evidence=None,
        details=None,
        observed_summary="Fallo en campo allowaccess\nValor actual: https",
        compliance_criterion="Métodos de administración permitidos: ssh https",
        finding_explanation="Este control evalúa el siguiente requisito: Métodos de administración permitidos",
        rationale=None,
        remediation=None,
        remediation_cmd=None,
        rule_rationale=None,
    )

    presented = present_finding(finding)

    assert (
        presented["observed_summary"]
        == "No cumple: se detectaron condiciones fuera del criterio."
    )
    assert "Métodos de administración permitidos" in presented["technical_evidence"]
    assert "Valor actual: https" in presented["technical_evidence"]
    assert "Fallo en campo" not in presented["technical_evidence"]
    assert "No disponible" not in presented["technical_evidence"]
    assert presented["finding_explanation"] is None


@pytest.mark.unit
def test_present_finding_humanizes_legacy_operator_failure():
    finding = SimpleNamespace(
        status=FindingStatus.FAILED,
        compliance_score=0,
        current_value="Fallo en evaluación de 'equals'\nValor actual (status): disable",
        expected_value="status equals enable",
    )

    evidence = present_finding(finding)["technical_evidence"]

    assert "La configuración observada no cumple el requisito." in evidence
    assert "Valor observado (Estado): Deshabilitado" in evidence
    assert "equals" not in evidence


@pytest.mark.unit
def test_finding_response_derives_rule_presentation_from_snapshot():
    finding = AuditFinding(
        rule_snapshot={
            "code": "RULE-1",
            "name": "Control",
            "description": "Descripción del control",
            "rule_spec": {
                "compliance_criterion": "Umbral de bloqueo igual a 3.",
                "finding_explanation": "Protege las cuentas administrativas.",
                "rationale": "Reduce intentos de acceso no autorizado.",
                "remediation": "Revise la política de bloqueo.",
            },
        },
        scope=RuleScope.GLOBAL,
        status=FindingStatus.FAILED,
        severity=RuleSeverity.HIGH,
        compliance_score=0,
        current_value="admin-lockout-threshold (default): 3",
        expected_value="admin-lockout-threshold equals 5",
        remediation_cmd="set admin-lockout-threshold 5",
        details={
            "evidence": [
                {
                    "subject": "990",
                    "subject_label": "policyid",
                    "matched": False,
                    "observations": [
                        {
                            "field": "internet-service",
                            "observed": "disable",
                            "expected": "enable",
                            "matched": False,
                        }
                    ],
                }
            ]
        },
        defaulted_fields={"system/global.admin-lockout-threshold": 3},
    )

    response = FindingResponse.model_validate(finding)

    assert response.rule_code == "RULE-1"
    assert response.compliance_criterion == "Umbral de bloqueo igual a 3."
    assert response.finding_explanation == "Protege las cuentas administrativas."
    assert response.rationale == "Reduce intentos de acceso no autorizado."
    assert response.remediation == "Revise la política de bloqueo."
    assert response.defaulted_fields == {
        "system/global.admin-lockout-threshold": 3
    }
    assert response.details.evidence[0].subject_label == "Política"
    assert response.details.evidence[0].observations[0].field_label == (
        "Servicio ISDB de destino"
    )
    assert response.details.evidence[0].observations[0].observed_display == (
        "Deshabilitado"
    )
    assert response.details.evidence[0].observations[0].expected_display == (
        "Habilitado"
    )


@pytest.mark.unit
def test_present_finding_avoids_translated_summary_repeating_raw_evidence():
    finding = SimpleNamespace(
        status=FindingStatus.PASSED,
        compliance_score=100,
        current_value="enable",
        expected_value="enable",
        reason=None,
        technical_evidence="No disponible",
        raw_evidence=None,
        details=None,
        observed_summary="Habilitado",
        compliance_criterion="Habilitado",
        finding_explanation=None,
        rationale=None,
        remediation=None,
        remediation_cmd=None,
        rule_rationale=None,
    )

    presented = present_finding(finding)

    assert (
        presented["observed_summary"]
        == "Cumple: la configuración revisada satisface el criterio."
    )
    assert presented["technical_evidence"] == "Habilitado"
    assert presented["finding_explanation"] is None


@pytest.mark.unit
def test_present_collection_uses_readable_criterion_without_evaluation_count():
    finding = SimpleNamespace(
        status=FindingStatus.PARTIAL,
        compliance_score=50,
        is_collection=True,
        current_value="[wan1] allowaccess: https",
        expected_value="allowaccess sin [https]\n(1/2 conformes)",
        compliance_criterion=None,
        rule_description="Las interfaces WAN no deben exponer servicios administrativos.",
        details=None,
    )

    presented = present_finding(finding)

    assert presented["compliance_criterion"] == (
        "Las interfaces WAN no deben exponer servicios administrativos."
    )
    assert "(1/2 conformes)" not in presented["compliance_criterion"]
    assert "Resultado de la evaluación de la colección:" in presented["technical_evidence"]


@pytest.mark.unit
def test_present_collection_removes_count_when_description_is_unavailable():
    finding = SimpleNamespace(
        status=FindingStatus.FAILED,
        compliance_score=0,
        is_collection=True,
        current_value="[wan1] allowaccess: https",
        expected_value="allowaccess sin [https]\n(0/1 conformes)",
        compliance_criterion=None,
        rule_description=None,
        details=None,
    )

    assert present_finding(finding)["compliance_criterion"] == (
        "El campo Métodos de administración permitidos no debe incluir https."
    )


@pytest.mark.unit
def test_finding_fields_order_and_merge_duplicate_control_criterion():
    finding = SimpleNamespace(
        rule_code="RULE-1",
        rule_id="rule-uuid",
        rule_description="Verifica que el acceso esté restringido.",
        rule_name="Access control",
        scope=None,
        partition_name=None,
        severity=RuleSeverity.HIGH,
        status=FindingStatus.FAILED,
        compliance_score=0,
        current_value="allowaccess: https",
        expected_value=None,
        reason=None,
        technical_evidence=None,
        raw_evidence=None,
        details=None,
        observed_summary=None,
        compliance_criterion="Verifica que el acceso esté restringido.",
        finding_explanation=None,
        rationale=None,
        remediation=None,
        remediation_cmd=None,
        rule_rationale=None,
    )

    fields = finding_fields(finding)
    labels = [label for label, _ in fields]

    assert labels[:5] == [
        "Regla ID",
        "Control y criterio",
        "Ámbito",
        "Estado",
        "Severidad",
    ]
    assert labels[5] == "Evidencia técnica"
    assert labels.count("Criterio de cumplimiento") == 0
    assert "Interpretación" not in labels
    assert "Riesgo / propósito" not in labels
    assert "Acción recomendada" not in labels
    assert "Métodos de administración permitidos" in dict(fields)["Evidencia técnica"]


@pytest.mark.unit
def test_finding_fields_export_default_provenance_and_distinct_remediation_command():
    finding = FindingResponse(
        rule_code="RULE-DEFAULT",
        rule_name="Control",
        scope=RuleScope.GLOBAL,
        status=FindingStatus.FAILED,
        severity=RuleSeverity.HIGH,
        compliance_score=0,
        remediation="Revise la política de bloqueo.",
        remediation_cmd="set admin-lockout-threshold 5",
        defaulted_fields={"system/global.admin-lockout-threshold": 3},
    )

    fields = dict(finding_fields(finding))

    assert fields["Campos evaluados con valor predeterminado"] == (
        "system/global.admin-lockout-threshold: 3"
    )
    assert fields["Acción recomendada"] == "Revise la política de bloqueo."
    assert fields["Comando de remediación"] == "set admin-lockout-threshold 5"


@pytest.mark.unit
def test_present_finding_keeps_only_a_distinct_custom_explanation():
    finding = SimpleNamespace(
        status=FindingStatus.FAILED,
        compliance_score=0,
        current_value="disable",
        expected_value="enable",
        compliance_criterion="Habilitado esperado",
        finding_explanation="La política debe habilitarse antes del acceso remoto.",
    )

    presented = present_finding(finding)

    assert presented["finding_explanation"] == (
        "La política debe habilitarse antes del acceso remoto."
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    "explanation",
    [
        "Habilitado esperado",
        "Este control evalúa el siguiente requisito: Habilitado esperado",
        "La configuración actual incumple el control; revise la evidencia y aplique la corrección recomendada.",
        "El cumplimiento es parcial (50.0%); revise los valores y elementos señalados en la evidencia.",
    ],
)
def test_present_finding_removes_repeated_explanations(explanation):
    finding = SimpleNamespace(
        status=FindingStatus.FAILED,
        compliance_score=0,
        compliance_criterion="Habilitado esperado",
        finding_explanation=explanation,
    )

    assert present_finding(finding)["finding_explanation"] is None
