from types import SimpleNamespace
import json
from pathlib import Path

import pytest

from app.core.config import Settings, settings
from app.hardening.engine import resolver as resolver_module
from app.hardening.engine.evaluator import HardeningEvaluator
from app.hardening.engine.metrics import build_audit_metrics_summary
from app.hardening.models import FindingStatus, RuleScope, RuleSeverity
from app.hardening.parsers.fortios_conf_parser import FortiOSConfParser
from app.hardening.schemas import HardeningProfileImportRequest
from app.hardening.services.profile_admin_service import ProfileAdminService


@pytest.mark.unit
def test_metrics_handle_enum_and_string_statuses_and_no_applicable_findings():
    findings = [
        {"status": FindingStatus.PASSED, "compliance_score": 100},
        {"status": "PARTIAL", "compliance_score": 50},
        {"status": "FAILED", "compliance_score": 20},
        {"status": FindingStatus.NOT_APPLICABLE, "compliance_score": 100},
    ]
    assert build_audit_metrics_summary(findings) == {
        "score": 56.67,
        "overall_score": 56.67,
        "total_passed": 1,
        "total_partial": 1,
        "total_failed": 1,
        "total_not_applicable": 1,
        "total_rules_evaluated": 4,
    }
    assert build_audit_metrics_summary(findings[3:])["score"] == 100.0


@pytest.mark.unit
def test_not_applicable_rule_is_excluded_from_final_score_denominator():
    applicable_rule = SimpleNamespace(
        id="SCORE-PASS",
        code="SCORE-PASS",
        name="Passing rule",
        default_severity=RuleSeverity.MEDIUM,
        target_entity="system/global",
        rule_spec={
            "type": "single_record",
            "target_path": "results",
            "checks": [
                {
                    "field": "hostname",
                    "operator": "equals",
                    "value": "firewall",
                }
            ],
        },
    )
    not_applicable_rule = SimpleNamespace(
        id="SCORE-NA",
        code="SCORE-NA",
        name="Missing entity rule",
        default_severity=RuleSeverity.LOW,
        target_entity="system/zone",
        rule_spec={
            "type": "single_record",
            "target_path": "results",
            "checks": [
                {
                    "field": "primary",
                    "operator": "equals",
                    "value": "1.1.1.1",
                }
            ],
        },
    )

    summary = HardeningEvaluator().evaluate_rules(
        rules=[applicable_rule, not_applicable_rule],
        parsed_config={
            "system/global": {"results": {"hostname": "firewall"}},
        },
    )

    assert summary.total_passed == 1
    assert summary.total_not_applicable == 1
    assert summary.score == 100.0
    assert [
        finding["status"].value for finding in summary.findings
    ] == ["PASSED", "NOT_APPLICABLE"]


@pytest.mark.unit
def test_deterministic_rule_renders_partial_failure_and_scores_controls():
    rule = SimpleNamespace(
        id="ZONE",
        code="ZONE",
        name="Zone control",
        default_severity=RuleSeverity.MEDIUM,
        target_entity="system/zone",
        rule_spec={
            "quantifier": "all",
            "checks": [{"field": "intrazone", "operator": "equals", "value": "deny"}],
            "remediation": "config system zone\n    set intrazone deny\nend",
            "output_template": {
                "partial": {
                    "summary": "Resumen: {passed_count}/{evaluated_count} zonas.",
                    "finding": "En {scope}: {passed_count}/{evaluated_count} zonas.",
                    "evidence": "Fallan {failed_count}:\n{failed_items_summary}",
                }
            },
        },
    )
    summary = HardeningEvaluator().evaluate_rules(
        [rule],
        {"system/zone": {"results": [
            {"name": "safe", "intrazone": "deny"},
            {"name": "unsafe", "intrazone": "allow"},
        ]}},
        firmware_version="7.4.0",
        scope_name="root",
    )
    finding = summary.findings[0]
    assert finding["status"].value == "PARTIAL"
    assert finding["compliance_score"] == 50.0
    assert summary.score == 50.0
    assert summary.total_partial == 1
    assert finding["details"]["summary"] == "Resumen: 1/2 zonas."
    assert finding["details"]["finding_translation"] == "En root: 1/2 zonas."
    assert "unsafe" in finding["details"]["evidence_summary"]
    assert "current_value" not in finding
    assert finding["remediation_cmd"] == "config system zone\n    set intrazone deny\nend"
    assert finding["remediation_cmd"] not in finding["details"]["evidence_summary"]


@pytest.mark.unit
@pytest.mark.parametrize(
    ("passed", "expected_status"),
    [(0, "FAILED"), (34, "FAILED"), (35, "PARTIAL"), (99, "PARTIAL"), (100, "PASSED")],
)
def test_partial_collection_respects_previous_threshold(passed, expected_status):
    rule = {
        "id": "THRESHOLD", "entity": "system/zone",
        "checks": [{"field": "intrazone", "operator": "equals", "value": "deny"}],
        "output_template": {"failed": {"finding": "0% cumplen"}},
    }
    records = [
        {"name": str(index), "intrazone": "deny" if index < passed else "allow"}
        for index in range(100)
    ]
    summary = HardeningEvaluator().evaluate_rules(
        [rule], {"system/zone": {"results": records}}
    )
    assert summary.findings[0]["status"].value == expected_status
    assert summary.score == passed
    if passed == 34:
        assert "34.0%" in summary.findings[0]["details"]["finding_translation"]


@pytest.mark.unit
def test_relational_failure_reasons_exclude_satisfied_or_and_protect_nested_values():
    rule = {
        "id": "RELATIONAL-REASONS", "entity": "records",
        "checks": [{
            "field": "reference", "operator": "references_resolve",
            "value": {
                "target": {"__entity__": "targets", "key": "name"},
                "check": {"logic": "AND", "checks": [
                    {"logic": "OR", "checks": [
                        {"field": "absent", "operator": "is_configured"},
                        {"field": "present", "operator": "is_configured"},
                    ]},
                    {"field": "password", "operator": "equals", "value": "expected"},
                ]},
            },
        }],
        "output_template": {"failed": {"evidence": "{failed_items_reasons}"}},
    }
    finding = HardeningEvaluator().evaluate_rules(
        [rule], {
            "records": {"results": [{"name": "item", "reference": "target"}]},
            "targets": {"results": [{
                "name": "target", "present": "yes", "password": "synthetic-secret",
            }]},
        },
    ).findings[0]
    assert finding["status"].value == "FAILED"
    assert "item" in finding["details"]["evidence_summary"]
    assert "password: Valor protegido" in finding["details"]["evidence_summary"]
    assert "absent" not in finding["details"]["evidence_summary"]
    assert "synthetic-secret" not in str(finding["details"])


@pytest.mark.unit
def test_failure_reasons_exclude_failed_checks_in_successful_or_group():
    rule = {
        "id": "OR-REASONS", "entity": "records",
        "checks": [
            {"logic": "OR", "checks": [
                {"field": "irrelevant", "operator": "equals", "value": "ok"},
                {"field": "valid", "operator": "equals", "value": "ok"},
            ]},
            {"field": "cause", "operator": "equals", "value": "ok"},
        ],
        "output_template": {"failed": {"evidence": "{failed_items_reasons}"}},
    }
    finding = HardeningEvaluator().evaluate_rules(
        [rule], {"records": {"results": [{
            "name": "item", "irrelevant": "bad", "valid": "ok", "cause": "bad",
        }]}},
    ).findings[0]
    evidence = finding["details"]["evidence_summary"]
    assert "item" in evidence and "cause" in evidence
    assert "irrelevant" not in evidence


@pytest.mark.unit
def test_score_just_below_threshold_remains_below_threshold_in_output():
    rule = {
        "id": "THRESHOLD-PRECISION", "entity": "system/zone",
        "checks": [{"field": "intrazone", "operator": "equals", "value": "deny"}],
    }
    records = [
        {"name": str(index), "intrazone": "deny" if index < 7000 else "allow"}
        for index in range(20001)
    ]
    finding = HardeningEvaluator().evaluate_rules(
        [rule], {"system/zone": {"results": records}}
    ).findings[0]
    assert finding["status"].value == "FAILED"
    assert finding["compliance_score"] < 35
    assert "35.0%" not in finding["details"]["finding_translation"]


@pytest.mark.unit
@pytest.mark.parametrize(
    ("threshold", "passed", "status"),
    [(50, 49, "FAILED"), (50, 50, "PARTIAL"), (50, 51, "PARTIAL"),
     (100, 99, "FAILED"), (100, 100, "PASSED")],
)
def test_evaluator_uses_configured_threshold(monkeypatch, threshold, passed, status):
    monkeypatch.setenv("PARTIAL_COMPLIANCE_THRESHOLD", str(threshold))
    configured = Settings(
        _env_file=None,
        SECRET_KEY="test-only-secret",
        DATABASE_URL="postgresql+asyncpg://test:test@localhost/test",
        FIRST_SUPERUSER_PASSWORD="unique-test-password",
    )
    monkeypatch.setattr(resolver_module, "settings", configured)
    rule = {
        "id": "CONFIGURED-THRESHOLD", "entity": "system/zone",
        "checks": [{"field": "intrazone", "operator": "equals", "value": "deny"}],
    }
    records = [
        {"name": str(index), "intrazone": "deny" if index < passed else "allow"}
        for index in range(100)
    ]
    summary = HardeningEvaluator().evaluate_rules(
        [rule], {"system/zone": {"results": records}}
    )
    assert (summary.findings[0]["status"].value, summary.score) == (status, passed)
    assert summary.total_failed == (status == "FAILED")
    assert summary.total_partial == (status == "PARTIAL")


@pytest.mark.unit
def test_configured_threshold_preserves_precision(monkeypatch):
    monkeypatch.setattr(settings, "PARTIAL_COMPLIANCE_THRESHOLD", 50.0)
    rule = {
        "id": "CONFIGURED-PRECISION", "entity": "system/zone",
        "checks": [{"field": "intrazone", "operator": "equals", "value": "deny"}],
    }
    records = [
        {"name": str(index), "intrazone": "deny" if index < 10000 else "allow"}
        for index in range(20001)
    ]
    finding = HardeningEvaluator().evaluate_rules(
        [rule], {"system/zone": {"results": records}}
    ).findings[0]
    assert finding["status"].value == "FAILED"
    assert finding["compliance_score"] < 50
    assert "50.0%" not in finding["details"]["finding_translation"]


@pytest.mark.unit
def test_decimal_threshold_preserves_precision_above_boundary(monkeypatch):
    monkeypatch.setattr(settings, "PARTIAL_COMPLIANCE_THRESHOLD", 50.001)
    rule = {
        "id": "DECIMAL-THRESHOLD", "entity": "system/zone",
        "checks": [{"field": "intrazone", "operator": "equals", "value": "deny"}],
    }
    records = [
        {"name": str(index), "intrazone": "deny" if index < 10001 else "allow"}
        for index in range(20001)
    ]
    finding = HardeningEvaluator().evaluate_rules(
        [rule], {"system/zone": {"results": records}}
    ).findings[0]
    assert finding["status"].value == "PARTIAL"
    assert finding["compliance_score"] >= 50.001


@pytest.mark.unit
def test_seven_of_eight_collection_items_are_partial():
    rule = {
        "id": "ZONES", "entity": "system/zone",
        "checks": [{"field": "intrazone", "operator": "equals", "value": "deny"}],
        "remediation": "set intrazone deny",
    }
    summary = HardeningEvaluator().evaluate_rules(
        [rule],
        {"system/zone": {"results": [
            {"name": str(index), "intrazone": "deny" if index < 7 else "allow"}
            for index in range(8)
        ]}},
    )
    finding = summary.findings[0]
    assert (finding["status"].value, finding["compliance_score"]) == ("PARTIAL", 87.5)
    assert (summary.total_partial, summary.total_failed, summary.score) == (1, 0, 87.5)
    assert finding["remediation_cmd"] == "set intrazone deny"
    assert finding["remediation_cmd"] not in finding["details"]["finding_translation"]
    assert finding["remediation_cmd"] not in finding["details"]["evidence_summary"]


@pytest.mark.unit
def test_single_record_partial_counts_top_level_conditions():
    rule = {
        "id": "SINGLE", "entity": "system/global",
        "checks": [
            {"field": "hostname", "operator": "equals", "value": "expected"},
            {"field": "admintimeout", "operator": "equals", "value": 5},
        ],
    }
    summary = HardeningEvaluator().evaluate_rules(
        [rule], {"system/global": {"results": {"hostname": "expected", "admintimeout": 10}}}
    )
    assert summary.findings[0]["status"].value == "PARTIAL"
    assert summary.findings[0]["compliance_score"] == 50
    assert summary.total_partial == 1
    assert "1/2 condiciones principales" in summary.findings[0]["details"]["finding_translation"]


@pytest.mark.unit
@pytest.mark.parametrize(("passed", "status"), [(6, "FAILED"), (7, "PARTIAL")])
def test_single_record_respects_partial_threshold(passed, status):
    rule = {
        "id": "SINGLE-THRESHOLD", "entity": "system/global",
        "checks": [
            {"field": "hostname", "operator": "equals", "value": "expected" if index < passed else "other"}
            for index in range(20)
        ],
    }
    finding = HardeningEvaluator().evaluate_rules(
        [rule], {"system/global": {"results": {"hostname": "expected"}}}
    ).findings[0]
    assert (finding["status"].value, finding["compliance_score"]) == (status, passed * 5)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("logic", "quantifier", "status", "score"),
    [("AND", "all", "PARTIAL", 50), ("OR", "all", "PASSED", 100),
     ("AND", "any", "FAILED", 0)],
)
def test_single_record_respects_groups_and_quantifiers(logic, quantifier, status, score):
    rule = {
        "id": "GROUP", "entity": "system/global", "logic": logic, "quantifier": quantifier,
        "checks": [
            {"logic": "OR", "checks": [
                {"field": "hostname", "operator": "equals", "value": "expected"},
                {"field": "hostname", "operator": "equals", "value": "alternative"},
            ]},
            {"field": "admintimeout", "operator": "equals", "value": 5},
        ],
    }
    result = HardeningEvaluator().evaluate_rules(
        [rule], {"system/global": {"results": {"hostname": "expected", "admintimeout": 10}}}
    ).findings[0]
    assert (result["status"].value, result["compliance_score"]) == (status, score)

@pytest.mark.unit
def test_quantifier_any_checks_multiple_entities_and_preconditions():
    rule = SimpleNamespace(
        id="LOG",
        code="LOG",
        name="Logging",
        default_severity=RuleSeverity.MEDIUM,
        target_entity="log/fortianalyzer/setting",
        rule_spec={
            "quantifier": "any",
            "entities": ["log/fortianalyzer/setting", "log/syslogd/setting"],
            "precondition": {"__entity__": "system/snmp/sysinfo", "status": "enable"},
            "checks": [{"field": "status", "operator": "equals", "value": "enable"}],
        },
    )
    data = {
        "log/fortianalyzer/setting": {"results": {"status": "disable"}},
        "log/syslogd/setting": {"results": {"status": "enable"}},
        "system/snmp/sysinfo": {"results": {"status": "enable"}},
    }
    evaluator = HardeningEvaluator()
    assert evaluator.evaluate_rules([rule], data).findings[0]["status"].value == "PASSED"
    data["system/snmp/sysinfo"]["results"]["status"] = "disable"
    assert evaluator.evaluate_rules([rule], data).findings[0]["status"].value == "NOT_APPLICABLE"


@pytest.mark.unit
def test_precondition_failure_does_not_use_empty_collection_template():
    rule = SimpleNamespace(
        id="PRE", code="PRE", name="Precondition", target_entity="system/ha",
        default_severity=RuleSeverity.MEDIUM,
        rule_spec={
            "quantifier": "all",
            "precondition": {"mode": "a-p"},
            "checks": [{"field": "password", "operator": "is_configured"}],
            "output_template": {"not_applicable": {
                "finding": "No hay registros.",
                "evidence": "No hay registros.",
            }},
        },
    )
    finding = HardeningEvaluator().evaluate_rules(
        [rule], {"system/ha": {"results": {"mode": "standalone"}}}
    ).findings[0]
    assert finding["status"].value == "NOT_APPLICABLE"
    assert "Precondición" in finding["details"]["evidence_summary"]
    assert "No hay registros" not in finding["details"]["finding_translation"]


@pytest.mark.unit
def test_evidence_formats_cli_values_and_redacts_sensitive_fields():
    rule = SimpleNamespace(
        id="CLI", code="CLI", name="CLI", target_entity="system/zone",
        default_severity=RuleSeverity.MEDIUM,
        rule_spec={
            "quantifier": "all",
            "checks": [
                {"field": "intrazone", "operator": "equals", "value": "deny"},
                {"field": "password", "operator": "equals", "value": "safe"},
            ],
        },
    )
    finding = HardeningEvaluator().evaluate_rules(
        [rule], {"system/zone": {"results": [
            {"name": "zone one", "intrazone": ["allow", "other"], "password": "private"}
        ]}}
    ).findings[0]
    evidence = finding["details"]["evidence_summary"]
    assert "config system zone" in evidence
    assert "intrazone: allow other" in evidence
    assert "set intrazone" not in evidence
    assert "private" not in evidence
    assert "Valor protegido" in evidence


@pytest.mark.unit
def test_evidence_reconstructs_config_with_requested_and_failed_fields():
    rule = SimpleNamespace(
        id="POLICY", code="POLICY", name="Policy", target_entity="firewall/policy",
        default_severity=RuleSeverity.MEDIUM,
        rule_spec={
            "fields": ["name", "action", "service"],
            "checks": [{"field": "action", "operator": "equals", "value": "deny"}],
            "output_template": {"failed": {
                "finding": "No cumple",
                "evidence": "{failed_items_summary}",
            }},
        },
    )
    finding = HardeningEvaluator().evaluate_rules(
        [rule], {"firewall/policy": {"results": [
            {"policyid": 7, "name": "web", "action": "accept", "service": ["HTTPS", "SSH"]}
        ]}}
    ).findings[0]
    evidence = finding["details"]["evidence_summary"]
    assert evidence == (
        "config firewall policy\n    7\n        name: web\n"
        "        action: accept\n        service: HTTPS SSH"
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    ("entity", "config", "field", "expected_evidence"),
    [
        (
            "system/global",
            'config system global\n    set hostname "original"\nend\n',
            "hostname",
            'config system global\n    hostname: original',
        ),
        (
            "system/zone",
            'config system zone\n    edit "zone-1"\n        set intrazone allow\n    next\nend\n',
            "intrazone",
            'config system zone\n    zone-1\n        intrazone: allow',
        ),
    ],
)
def test_backup_evidence_uses_lab_cli_format(entity, config, field, expected_evidence):
    from app.hardening.parsers.fortios_conf_parser import FortiOSConfParser

    rule = {
        "id": "TEST", "entity": entity,
        "scope": "GLOBAL" if entity == "system/global" else "VDOM",
        "checks": [{"field": field, "operator": "equals", "value": "expected"}],
        "output_template": {"failed": {
            "finding": "El control no cumple.",
            "evidence": "{failed_items_summary}",
        }},
        "remediation": "execute remediation",
    }
    parsed = FortiOSConfParser().parse(
        config, rules=[rule], target_vdom="global" if rule["scope"] == "GLOBAL" else "root"
    )
    finding = HardeningEvaluator().evaluate_rules(
        [rule], parsed.cmdb_dump, firmware_version="7.4.0", scope_name="root"
    ).findings[0]
    assert finding["details"]["finding_translation"] == "El control no cumple."
    assert "current_value" not in finding
    assert finding["details"]["evidence_summary"] == expected_evidence
    assert finding["remediation_cmd"] == "execute remediation"


@pytest.mark.unit
def test_unavailable_dependency_is_not_reported_as_compliance():
    rule = SimpleNamespace(
        id="DNS",
        code="DNS",
        name="DNS",
        default_severity=RuleSeverity.MEDIUM,
        target_entity="system/dns",
        rule_spec={
            "quantifier": "all",
            "checks": [{"field": "primary", "operator": "is_configured"}],
        },
    )
    result = HardeningEvaluator().evaluate_rules(
        [rule], {"system/dns": {"unavailable_reason": "No hay acceso."}}
    )
    assert result.findings[0]["status"].value == "NOT_APPLICABLE"
    assert result.findings[0]["details"]["evidence_summary"] == "No hay acceso."


@pytest.mark.unit
def test_legacy_conditions_are_rejected_instead_of_silently_misinterpreted():
    rule = SimpleNamespace(
        code="OLD", name="Old rule", target_entity="system/global",
        rule_spec={"checks": [{"field": "hostname", "operator": "equals", "expected": "firewall"}]},
    )
    with pytest.raises(ValueError, match="formato anterior"):
        HardeningEvaluator().evaluate_rules(
            [rule], {"system/global": {"results": {"hostname": "firewall"}}}
        )


@pytest.mark.unit
@pytest.mark.parametrize(
    ("source", "destination", "status"),
    [("all", "all", "FAILED"), ("all", "internal", "PASSED")],
)
def test_multi_field_condition_is_preserved(source, destination, status):
    rule = SimpleNamespace(
        id="POLICY", code="POLICY", name="Policy",
        default_severity=RuleSeverity.MEDIUM, target_entity="firewall/policy",
        rule_spec={
            "quantifier": "all",
            "checks": [{
                "logic": "OR",
                "checks": [
                    {"field": "srcaddr", "operator": "not_contains_any", "value": ["all"]},
                    {"field": "dstaddr", "operator": "not_contains_any", "value": ["all"]},
                ],
            }],
        },
    )
    result = HardeningEvaluator().evaluate_rules(
        [rule],
        {"firewall/policy": {"results": [
            {"policyid": 1, "srcaddr": source, "dstaddr": destination}
        ]}},
    )
    assert result.findings[0]["status"].value == status


@pytest.mark.unit
@pytest.mark.parametrize(
    ("communities", "status"),
    [
        ([], "PASSED"),
        ([{"id": 1, "name": "public"}], "FAILED"),
        ([{"id": 1, "status": "disable"}], "PASSED"),
        ([{"id": 1, "status": "enable"}], "FAILED"),
        ([{"id": 1, "status": "disable"}, {"id": 2, "status": "enable"}], "FAILED"),
        (None, "NOT_APPLICABLE"),
    ],
)
def test_fortinet_snmp_community_absence_is_evaluated(communities, status):
    catalog = (
        Path(__file__).resolve().parents[3] / "app" / "hardening" / "benchmarks"
        / "fortinet_bp" / "Fortinet_Best_Practices.json"
    )
    rules = json.loads(catalog.read_text(encoding="utf-8"))["rules"]
    rule = next(rule for rule in rules if rule["id"] == "FORTI-021")
    config = {} if communities is None else {"system/snmp/community": {"results": communities}}
    result = HardeningEvaluator().evaluate_rules(
        [rule], config
    )
    assert result.findings[0]["status"].value == status


@pytest.mark.unit
@pytest.mark.parametrize(
    ("proposals", "groups", "status"),
    [
        (["3des-sha1"], [14], "FAILED"),
        (["aes256-sha256", "aes128-sha1"], [14], "FAILED"),
        ("aes256-md5", [14], "FAILED"),
        ("AES256GCM-PRFSHA1", [14], "FAILED"),
        (["aes256-sha256", "aes256gcm-prfsha384"], [14, 19], "PASSED"),
        (["aes256-sha256"], [2, 14], "FAILED"),
    ],
)
def test_fortinet_ipsec_proposals_reject_weak_algorithms(proposals, groups, status):
    catalog = (
        Path(__file__).resolve().parents[3] / "app" / "hardening" / "benchmarks"
        / "fortinet_bp" / "Fortinet_Best_Practices.json"
    )
    rules = json.loads(catalog.read_text(encoding="utf-8"))["rules"]
    rule = next(rule for rule in rules if rule["id"] == "FORTI-037")
    result = HardeningEvaluator().evaluate_rules(
        [rule], {"vpn/ipsec/phase1-interface": {"results": [
            {"name": "tunnel-example", "proposal": proposals, "dhgrp": groups}
        ]}},
    )
    assert result.findings[0]["status"].value == status


@pytest.mark.unit
def test_filtered_count_preserves_aggregate_precondition():
    rule = {
        "id": "FILTERED-COUNT",
        "entity": "system/snmp/community",
        "aggregation": "count",
        "where": {"status": "enable"},
        "precondition": {"collection_size": 2},
        "checks": [{"field": "collection_size", "operator": "equals", "value": 1}],
    }
    result = HardeningEvaluator().evaluate_rules(
        [rule], {"system/snmp/community": {"results": [
            {"id": 1, "status": "enable"}, {"id": 2, "status": "disable"},
        ]}},
    )
    assert result.findings[0]["status"] == FindingStatus.PASSED


@pytest.mark.unit
@pytest.mark.parametrize(
    ("rule_id", "scope", "config"),
    [
        ("FORTI-021", "global", 'config system snmp community\n edit 1\n'
         '  set name "example"\n  set status disable\n next\nend\n'),
        ("FORTI-030", "root", 'config firewall DoS-policy\n edit 1\n'
         '  set name "example"\n  set status enable\n next\nend\n'),
    ],
)
def test_fortinet_profile_rules_evaluate_parsed_backup(rule_id, scope, config):
    catalog = (
        Path(__file__).resolve().parents[3] / "app" / "hardening" / "benchmarks"
        / "fortinet_bp" / "Fortinet_Best_Practices.json"
    )
    profile = HardeningProfileImportRequest.model_validate_json(catalog.read_text(encoding="utf-8"))
    item = next(rule for rule in profile.rules if rule.id == rule_id)
    data = ProfileAdminService.build_rule_data(
        item, profile.standard or profile.code, profile.target_platform, profile.category.value
    )
    rule = SimpleNamespace(id=rule_id, **data)
    parsed = FortiOSConfParser().parse(config, rules=[rule], target_vdom=scope)
    result = HardeningEvaluator().evaluate_rules(
        [rule], parsed.cmdb_dump, firmware_version="7.4.13", scope_name=scope
    )
    assert result.findings[0]["status"] == FindingStatus.PASSED
