from dataclasses import replace
from types import SimpleNamespace

import pytest

from app.hardening.models import FindingStatus, RuleScope, RuleSeverity
from app.hardening.presentation.catalog import (
    DEFAULT_HARDENING_PRESENTATION_CATALOG,
    HardeningPresentationCatalog,
    load_presentation_catalog,
)
from app.hardening.presentation.presenters import (
    fortios_field_label,
    normalize_fortios_text,
    present_finding,
)
from app.hardening.schemas import BackupAuditResponse, RuleGroupResponse
from app.hardening.services.report_query_service import ReportQueryService


def _finding_payload():
    return {
        "status": FindingStatus.FAILED,
        "severity": RuleSeverity.HIGH,
        "compliance_score": 0,
        "details": {
            "collector": "fortios",
            "evidence": [
                {
                    "subject": "wan1",
                    "subject_label": "Interface",
                    "matched": False,
                    "observations": [
                        {
                            "field": "status",
                            "observed": "disable",
                            "expected": "enable",
                            "matched": False,
                        }
                    ],
                }
            ],
        },
    }


def test_backup_response_uses_typed_findings_in_each_scope():
    finding = _finding_payload()
    response = BackupAuditResponse.model_validate(
        {
            "device_info": {
                "model": "FortiGate",
                "firmware_version": "7.4.0",
                "vdom_enabled": True,
                "scope_evaluated": "FULL_BACKUP",
            },
            "score": 0,
            "overall_score": 0,
            "total_passed": 0,
            "total_partial": 0,
            "total_failed": 1,
            "total_not_applicable": 0,
            "total_rules_evaluated": 1,
            "findings": [finding],
            "global_report": {
                "score": 0,
                "total_passed": 0,
                "total_partial": 0,
                "total_failed": 1,
                "total_not_applicable": 0,
                "findings": [finding],
            },
            "vdom_reports": [
                {
                    "vdom_name": "root",
                    "score": 0,
                    "total_passed": 0,
                    "total_partial": 0,
                    "total_failed": 1,
                    "total_not_applicable": 0,
                    "findings": [finding],
                }
            ],
        }
    )

    serialized = response.model_dump(mode="json")
    all_findings = [
        serialized["findings"][0],
        serialized["global_report"]["findings"][0],
        serialized["vdom_reports"][0]["findings"][0],
    ]

    for presented in all_findings:
        observation = presented["details"]["evidence"][0]["observations"][0]
        assert observation["field_label"] == "Estado"
        assert observation["observed_display"] == "Deshabilitado"
        assert observation["expected_display"] == "Habilitado"
        assert presented["observed_summary"].startswith("No cumple:")
        assert presented["details"]["collector"] == "fortios"


def test_rule_catalog_response_validates_nested_rule_contract():
    response = RuleGroupResponse.model_validate(
        {
            "category": "SYSTEM",
            "count": 1,
            "rules": [
                {
                    "id": "rule-1",
                    "code": "CIS-1.1",
                    "profile_id": "profile-1",
                    "name": "Control",
                    "category": "SYSTEM",
                    "default_severity": "HIGH",
                    "scope": RuleScope.GLOBAL,
                    "target_entity": "system/global",
                    "compatibility": {},
                    "is_enabled": True,
                }
            ],
        }
    )

    assert response.rules[0].default_severity is RuleSeverity.HIGH
    assert response.model_dump(mode="json")["rules"][0]["scope"] == "GLOBAL"


def test_presentation_catalog_can_supply_alternate_labels():
    base = DEFAULT_HARDENING_PRESENTATION_CATALOG
    catalog = HardeningPresentationCatalog(
        value_labels={"enable": "Activo"},
        field_labels={"status": "Condición"},
        status_labels=base.status_labels,
        observed_summaries=base.observed_summaries,
        messages=base.messages,
        export_labels=base.export_labels,
        placeholders=base.placeholders,
        redundant_explanations=base.redundant_explanations,
        redundant_explanation_prefix=base.redundant_explanation_prefix,
        partial_redundancy_prefix=base.partial_redundancy_prefix,
        partial_redundancy_suffix=base.partial_redundancy_suffix,
        unavailable_value=base.unavailable_value,
        unclassified_status=base.unclassified_status,
        unknown_observed_summary=base.unknown_observed_summary,
    )

    assert normalize_fortios_text("enable", catalog) == "Activo"
    assert fortios_field_label("status", catalog) == "Condición"


def test_presentation_messages_can_be_overridden_without_code_changes():
    base = DEFAULT_HARDENING_PRESENTATION_CATALOG
    messages = dict(base.messages)
    messages["legacy_evaluation_failure"] = "Configuración no conforme."
    catalog = replace(base, messages=messages)
    finding = SimpleNamespace(
        status=FindingStatus.FAILED,
        compliance_score=0,
        current_value="Fallo en evaluación de 'equals'",
    )

    presented = present_finding(finding, catalog)

    assert "Configuración no conforme." in presented["technical_evidence"]


def test_default_presentation_catalog_is_loaded_from_json():
    catalog = load_presentation_catalog("es-CO")

    assert catalog is DEFAULT_HARDENING_PRESENTATION_CATALOG
    assert normalize_fortios_text("disable", catalog) == "Deshabilitado"
    assert fortios_field_label("status", catalog) == "Estado"


def test_missing_presentation_locale_fails_without_silent_fallback():
    with pytest.raises(FileNotFoundError, match="No existe el catálogo"):
        load_presentation_catalog("fr-FR")


async def test_report_query_service_builds_typed_rule_catalog():
    rule = SimpleNamespace(
        id="rule-1",
        code="CIS-1.1",
        profile_id="profile-1",
        profile=SimpleNamespace(name="Perfil"),
        name="Control",
        description="Descripción",
        category="system",
        standard="CIS",
        default_severity=RuleSeverity.HIGH,
        scope=RuleScope.GLOBAL,
        target_entity="system/global",
        compatibility={},
        is_enabled=True,
        rule_spec={"compliance_criterion": "Habilitado"},
    )

    class Repository:
        async def get_catalog_rules(self, standard=None):
            return [rule]

    groups = await ReportQueryService(Repository()).get_available_rules_catalog()

    assert groups[0].category == "SYSTEM"
    assert groups[0].count == 1
    assert groups[0].rules[0].default_severity is RuleSeverity.HIGH
    assert groups[0].rules[0].compliance_criterion == "Habilitado"
