import pytest
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

from app.hardening.engine.declarative import DeclarativeRuleEngine
from app.hardening.engine.evaluator import HardeningEvaluator
from app.hardening.models import FindingStatus, HardeningRule, RuleScope, RuleSeverity
from app.hardening.service import HardeningService


@pytest.fixture
def sample_wan_rule():
    return HardeningRule(
        id=UUID("00000000-0000-0000-0000-000000000013"),
        profile_id=uuid4(),
        code="CIS-1.3",
        name="Disable Management Services on WAN",
        description="Garantiza que la interfaz WAN no exponga servicios administrativos.",
        category="Network Settings",
        standard="CIS",
        target_platform="fortigate",
        default_severity=RuleSeverity.HIGH,
        scope=RuleScope.VDOM,
        is_enabled=True,
        target_entity="network/wan_interface",
        compatibility={"platforms": ["fortigate"]},
        rule_spec={
            "type": "single_record",
            "target_path": "results",
            "checks": [
                {
                    "field": "allowaccess",
                    "operator": "disjoint_tokens",
                    "forbidden": ["https", "http", "ping", "ssh", "snmp", "radius-acct"],
                    "description": "La interfaz WAN no debe tener servicios administrativos expuestos",
                }
            ],
            "remediation_cmd": "config system interface...",
        },
    )


@pytest.mark.unit
def test_declarative_engine_evaluates_normalized_wan_pass(sample_wan_rule):
    engine = DeclarativeRuleEngine()
    
    # Simula el dump normalizado inyectado por el fetcher/normalizer
    normalized_dump = {
        "network/wan_interface": {
            "results": {
                "name": "port1",
                "ip": "200.1.2.3/24",
                "role": "undefined",
                "allowaccess": "fgfm auto-ipsec",
            }
        }
    }

    result = engine.evaluate_rule(
        rule_meta={
            "id": sample_wan_rule.code,
            "target_entity": sample_wan_rule.target_entity,
        },
        rule_spec=sample_wan_rule.rule_spec,
        raw_dump=normalized_dump,
    )

    assert result.status == FindingStatus.PASSED
    assert result.compliance_score == 100.0


@pytest.mark.unit
def test_declarative_engine_evaluates_normalized_wan_fail(sample_wan_rule):
    engine = DeclarativeRuleEngine()

    # Simula WAN con HTTPS y PING expuestos
    normalized_dump = {
        "network/wan_interface": {
            "results": {
                "name": "wan1",
                "ip": "190.10.20.1/24",
                "role": "wan",
                "allowaccess": "https ping fgfm",
            }
        }
    }

    result = engine.evaluate_rule(
        rule_meta={
            "id": sample_wan_rule.code,
            "target_entity": sample_wan_rule.target_entity,
        },
        rule_spec=sample_wan_rule.rule_spec,
        raw_dump=normalized_dump,
    )

    assert result.status == FindingStatus.FAILED
    assert result.compliance_score == 0.0
    assert "https" in result.current_value or "ping" in result.current_value


NESTED_ANY_OF = {
    "any_of": [
        {"field": "type", "operator": "equals", "expected": "fortiguard"},
        {"field": "ntpserver", "operator": "not_empty"},
    ]
}


@pytest.mark.unit
@pytest.mark.parametrize(
    ("record", "expected_status"),
    [
        ({"ntpsync": "enable", "type": "fortiguard"}, FindingStatus.PASSED),
        ({"ntpsync": "enable", "type": "custom", "ntpserver": [{"server": "10.0.0.1"}]}, FindingStatus.PASSED),
        ({"ntpsync": "enable", "type": "custom", "ntpserver": []}, FindingStatus.PARTIAL),
    ],
)
def test_single_record_supports_any_of_group_inside_checks(record, expected_status):
    result = DeclarativeRuleEngine().evaluate_rule(
        rule_meta={"id": "CIS-FGT-2.1.4", "target_entity": "system/ntp"},
        rule_spec={
            "type": "single_record",
            "target_path": "results",
            "checks": [
                {"field": "ntpsync", "operator": "equals", "expected": "enable"},
                NESTED_ANY_OF,
            ],
        },
        raw_dump={"system/ntp": {"results": record}},
    )

    assert result.status == expected_status


@pytest.mark.unit
def test_repeated_field_evidence_keeps_each_readable_expectation():
    result = DeclarativeRuleEngine().evaluate_rule(
        rule_meta={"id": "CIS-FGT-2.1.5", "target_entity": "system/global"},
        rule_spec={
            "type": "single_record",
            "target_path": "results",
            "checks": [
                {
                    "field": "hostname",
                    "operator": "not_empty",
                    "description": "El hostname debe estar configurado.",
                },
                {
                    "field": "hostname",
                    "operator": "not_regex_match",
                    "expected": "^(FortiGate|FGT|FG-)",
                    "description": "El hostname no debe comenzar con un modelo genérico.",
                },
            ],
        },
        raw_dump={"system/global": {"results": {"hostname": "FG-60F"}}},
    )

    observations = [
        observation
        for group in result.details["evidence"]
        for observation in group["observations"]
    ]

    assert [observation["field"] for observation in observations] == [
        "hostname",
        "hostname",
    ]
    assert [observation["expected"] for observation in observations] == [
        "Configurado (no vacío)",
        "El hostname no debe comenzar con un modelo genérico.",
    ]
    assert [observation["observed"] for observation in observations] == [
        "FG-60F",
        "FG-60F",
    ]


@pytest.mark.unit
def test_passing_collection_preserves_observed_evidence_without_secrets():
    result = DeclarativeRuleEngine().evaluate_rule(
        rule_meta={"id": "test", "target_entity": "system/admin"},
        rule_spec={
            "type": "collection",
            "target_path": "results",
            "identifier_field": "name",
            "checks": [
                {"field": "accprofile", "operator": "not_empty"},
                {"field": "password", "operator": "not_empty"},
            ],
        },
        raw_dump={"system/admin": {"results": [
            {"name": "admin-a", "accprofile": "super_admin", "password": "synthetic-secret"},
            {"name": "admin-b", "accprofile": "readonly", "password": "synthetic-secret-2"},
        ]}},
    )

    assert result.status == FindingStatus.PASSED
    evidence = result.details["evidence"]
    assert [group["subject"] for group in evidence] == ["admin-a", "admin-b"]
    assert [group["observations"][0]["observed"] for group in evidence] == [
        "super_admin", "readonly",
    ]
    assert all(group["matched"] for group in evidence)
    assert all(group["observations"][1]["observed"] == "Valor protegido" for group in evidence)
    assert "synthetic-secret" not in str(result.details)


@pytest.mark.unit
def test_passing_collection_does_not_expose_unidentified_structured_values():
    result = DeclarativeRuleEngine().evaluate_rule(
        rule_meta={"id": "test", "target_entity": "test/items"},
        rule_spec={
            "type": "collection",
            "target_path": "results",
            "checks": [{"field": "settings", "operator": "not_empty"}],
        },
        raw_dump={"test/items": {"results": [
            {"settings": {"password": "synthetic-secret"}},
        ]}},
    )

    evidence = result.details["evidence"]
    assert evidence[0]["subject"] is None
    assert evidence[0]["observations"][0]["observed"] == "Valor protegido"
    assert "synthetic-secret" not in str(result.details)


@pytest.mark.unit
def test_evaluator_presents_passing_collection_evidence():
    summary = HardeningEvaluator().evaluate_rules(
        rules=[{
            "id": "RULE-ADMIN",
            "code": "RULE-ADMIN",
            "name": "Perfiles administrativos",
            "scope": RuleScope.GLOBAL,
            "default_severity": RuleSeverity.MEDIUM,
            "target_entity": "system/admin",
            "rule_spec": {
                "type": "collection",
                "target_path": "results",
                "checks": [{"field": "accprofile", "operator": "not_empty"}],
            },
        }],
        parsed_config={"system/admin": {"results": [
            {"name": "admin-a", "accprofile": "readonly"},
        ]}},
    )

    finding = summary.findings[0]
    assert finding["status"] == FindingStatus.PASSED
    observation = finding["details"]["evidence"][0]["observations"][0]
    assert observation["observed_display"] == "readonly"
    assert "readonly" in finding["technical_evidence"]


@pytest.mark.unit
def test_collection_supports_any_of_group_inside_checks():
    result = DeclarativeRuleEngine().evaluate_rule(
        rule_meta={"id": "CIS-FGT-3.2", "target_entity": "system/ntp"},
        rule_spec={"type": "collection", "target_path": "results", "checks": [NESTED_ANY_OF]},
        raw_dump={"system/ntp": {"results": [
            {"name": "a", "type": "fortiguard"},
            {"name": "b", "type": "custom", "ntpserver": []},
        ]}},
    )

    assert result.status == FindingStatus.PARTIAL
    assert "[b]" in result.current_value
    assert "any_of" not in result.current_value
    evidence = result.details["evidence"]
    assert len(evidence) == 1
    assert evidence[0]["subject"] == "b"
    assert [observation["field"] for observation in evidence[0]["observations"]] == [
        "type",
        "ntpserver",
    ]
    assert [observation["observed"] for observation in evidence[0]["observations"]] == [
        "custom",
        "[] (Vacío)",
    ]
    assert [observation["expected"] for observation in evidence[0]["observations"]] == [
        "fortiguard",
        "Configurado (no vacío)",
    ]
    assert all(not observation["matched"] for observation in evidence[0]["observations"])


@pytest.mark.unit
def test_failed_policy_any_of_captures_observed_fields_without_operator_names():
    result = DeclarativeRuleEngine().evaluate_rule(
        rule_meta={"id": "CIS-FGT-3.3", "target_entity": "firewall/policy"},
        rule_spec={
            "type": "collection",
            "target_path": "results",
            "identifier_field": "policyid",
            "filter": {
                "all_of": [
                    {"field": "action", "operator": "not_equals", "value": "accept"},
                    {"field": "status", "operator": "equals", "value": "enable"},
                ]
            },
            "checks": [
                {
                    "any_of": [
                        {
                            "all_of": [
                                {
                                    "field": "internet-service",
                                    "operator": "equals",
                                    "expected": "enable",
                                },
                                {
                                    "field": "internet-service-name",
                                    "operator": "contains_token",
                                    "expected": "Tor-Exit.Node",
                                },
                            ]
                        },
                        {
                            "all_of": [
                                {
                                    "field": "internet-service-src",
                                    "operator": "equals",
                                    "expected": "enable",
                                },
                                {
                                    "field": "internet-service-src-name",
                                    "operator": "contains_token",
                                    "expected": "Tor-Exit.Node",
                                },
                            ]
                        },
                    ]
                }
            ],
        },
        raw_dump={
            "firewall/policy": {
                "results": [
                    {
                        "policyid": 990,
                        "action": "deny",
                        "status": "enable",
                        "internet-service": "disable",
                        "internet-service-name": "",
                        "internet-service-src": "disable",
                        "internet-service-src-name": "",
                    }
                ]
            }
        },
    )

    assert result.status == FindingStatus.FAILED
    assert "any_of" not in result.current_value
    evidence = result.details["evidence"]
    assert evidence[0]["subject"] == "990"
    assert [
        (observation["field"], observation["observed"])
        for observation in evidence[0]["observations"]
    ] == [
        ("internet-service", "disable"),
        ("internet-service-src", "disable"),
    ]
    assert [
        observation["expected"] for observation in evidence[0]["observations"]
    ] == ["enable", "enable"]


@pytest.mark.unit
def test_single_record_evidence_includes_each_dns_field_and_expected_value():
    result = DeclarativeRuleEngine().evaluate_rule(
        rule_meta={"id": "CIS-FGT-1.1", "target_entity": "system/dns"},
        rule_spec={
            "type": "single_record",
            "target_path": "results",
            "checks": [
                {
                    "field": "primary",
                    "operator": "not_in",
                    "forbidden": ["0.0.0.0"],
                },
                {
                    "field": "secondary",
                    "operator": "not_in",
                    "forbidden": ["0.0.0.0"],
                },
            ],
        },
        raw_dump={
            "system/dns": {
                "results": {
                    "primary": "172.16.5.214",
                    "secondary": "172.16.5.100",
                }
            }
        },
    )

    observations = [
        observation
        for group in result.details["evidence"]
        for observation in group["observations"]
    ]

    assert [observation["field"] for observation in observations] == [
        "primary",
        "secondary",
    ]
    assert [observation["observed"] for observation in observations] == [
        "172.16.5.214",
        "172.16.5.100",
    ]
    assert [observation["expected"] for observation in observations] == [
        "Ninguno de: 0.0.0.0",
        "Ninguno de: 0.0.0.0",
    ]


@pytest.mark.unit
def test_single_record_reports_fields_resolved_from_catalog_defaults():
    result = DeclarativeRuleEngine().evaluate_rule(
        rule_meta={"id": "RULE-DEFAULT", "target_entity": "alertemail/setting"},
        rule_spec={
            "type": "single_record",
            "target_path": "results",
            "checks": [
                {"field": "severity", "operator": "equals", "expected": "information"}
            ],
        },
        raw_dump={"alertemail/setting": {"results": {}}},
    )

    assert result.status == FindingStatus.PASSED
    assert result.defaulted_fields == {"alertemail/setting.severity": "information"}
    assert "severity (default): information" in result.current_value


@pytest.mark.unit
def test_default_provenance_includes_preconditions_and_collection_filters():
    engine = DeclarativeRuleEngine()
    precondition_result = engine.evaluate_rule(
        rule_meta={"id": "RULE-PRECONDITION", "target_entity": "alertemail/setting"},
        rule_spec={
            "type": "single_record",
            "target_path": "results",
            "precondition": {
                "field": "severity",
                "operator": "equals",
                "expected": "debug",
            },
            "checks": [],
        },
        raw_dump={"alertemail/setting": {"results": {}}},
    )
    collection_result = engine.evaluate_rule(
        rule_meta={"id": "RULE-COLLECTION", "target_entity": "antivirus/profile"},
        rule_spec={
            "type": "collection",
            "target_path": "results",
            "filter": {
                "field": "feature-set",
                "operator": "equals",
                "value": "flow",
            },
            "checks": [],
        },
        raw_dump={"antivirus/profile": {"results": [{"name": "default-profile"}]}},
    )

    assert precondition_result.status == FindingStatus.NOT_APPLICABLE
    assert precondition_result.defaulted_fields == {
        "alertemail/setting.severity": "information"
    }
    assert collection_result.status == FindingStatus.PASSED
    assert collection_result.defaulted_fields == {
        "antivirus/profile.feature-set": "flow"
    }


@pytest.mark.unit
def test_hardening_evaluator_exposes_default_provenance_on_findings():
    summary = HardeningEvaluator().evaluate_rules(
        rules=[
            {
                "id": "RULE-DEFAULT",
                "code": "RULE-DEFAULT",
                "name": "Default-valued control",
                "scope": RuleScope.GLOBAL,
                "default_severity": RuleSeverity.MEDIUM,
                "target_entity": "alertemail/setting",
                "rule_spec": {
                    "type": "single_record",
                    "target_path": "results",
                    "checks": [
                        {
                            "field": "severity",
                            "operator": "equals",
                            "expected": "information",
                        }
                    ],
                },
            }
        ],
        parsed_config={"alertemail/setting": {"results": {}}},
    )

    assert summary.findings[0]["defaulted_fields"] == {
        "alertemail/setting.severity": "information"
    }


@pytest.mark.unit
def test_hardening_evaluator_summary_with_threshold(sample_wan_rule):
    evaluator = HardeningEvaluator(partial_threshold=35.0)

    raw_dump = {
        "network/wan_interface": {
            "results": {
                "name": "port1",
                "allowaccess": "fgfm auto-ipsec",
            }
        }
    }

    summary = evaluator.evaluate_rules(
        rules=[sample_wan_rule],
        parsed_config=raw_dump,
    )

    assert summary.total_passed == 1
    assert summary.total_failed == 0
    assert summary.score == 100.0
    assert len(summary.findings) == 1
    assert summary.findings[0]["rule_id"] == sample_wan_rule.id
    assert summary.findings[0]["rule_code"] == "CIS-1.3"
    assert summary.findings[0]["rule_description"] == sample_wan_rule.description
    assert summary.findings[0]["scope"] == RuleScope.VDOM