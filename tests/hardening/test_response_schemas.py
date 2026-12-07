from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.hardening.models import FindingStatus, HardeningRule, RuleScope, RuleSeverity
from app.hardening.schemas import BackupAuditResponse, HardeningProfileImportRequest, RuleGroupResponse
from app.hardening.services.profile_admin_service import ProfileAdminService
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


def test_native_catalog_rule_import_keeps_templates_and_compatibility():
    profile = HardeningProfileImportRequest.model_validate({
        "name": "Native profile",
        "code": "NATIVE",
        "rules": [{
            "id": "RULE-1",
            "title": "Native rule",
            "entity": "system/dns",
            "min_version": "7.0.0",
            "quantifier": "all",
            "checks": [{"field": "primary", "operator": "is_configured"}],
            "output_template": {"passed": {"finding": "Cumple", "evidence": "Configurado"}},
        }],
    })
    rule = profile.rules[0]
    assert rule.entity == "system/dns"
    assert rule.min_version == "7.0.0"
    assert rule.output_template["passed"]["finding"] == "Cumple"
    persisted = ProfileAdminService.build_rule_data(rule, "CIS", "fortigate", "custom")
    detail = ProfileAdminService._to_rule_detail(
        HardeningRule(id=uuid4(), profile_id=uuid4(), is_enabled=True, **persisted)
    )
    exported = ProfileAdminService._to_import_item(detail).model_dump(exclude_none=True)
    assert exported["id"] == "RULE-1"
    assert exported["checks"] == [{"field": "primary", "operator": "is_configured"}]
    assert exported["output_template"]["passed"]["finding"] == "Cumple"
    assert "condition" not in exported


def test_legacy_rule_format_is_rejected_at_import():
    with pytest.raises(ValueError):
        HardeningProfileImportRequest.model_validate({
            "name": "Legacy profile", "code": "LEGACY",
            "rules": [{
                "rule_id": "RULE-1", "title": "Old", "target_endpoint": "system/dns",
                "condition": {"checks": [{"field": "primary", "operator": "equals", "expected": "x"}]},
            }],
        })


@pytest.mark.parametrize("check", [
    {"checks": [{"field": "status", "operator": "unknown"}]},
    {"field": "items", "operator": "collection_any", "value": {
        "field": "status", "operator": "equals", "expected": "enable",
    }},
])
def test_import_rejects_invalid_nested_checks(check):
    with pytest.raises(ValueError):
        HardeningProfileImportRequest.model_validate({
            "name": "Invalid profile", "code": "INVALID",
            "rules": [{
                "id": "RULE-1", "title": "Invalid", "entity": "system/dns",
                "checks": [check],
            }],
        })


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
        assert observation["field"] == "status"
        assert observation["observed"] == "disable"
        assert observation["expected"] == "enable"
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
        rule_spec={"output_template": {"pass": "Cumple"}},
    )

    class Repository:
        async def get_catalog_rules(self, standard=None):
            return [rule]

    groups = await ReportQueryService(Repository()).get_available_rules_catalog()

    assert groups[0].category == "SYSTEM"
    assert groups[0].count == 1
    assert groups[0].rules[0].default_severity is RuleSeverity.HIGH
    assert groups[0].rules[0].target_entity == "system/global"
