import json
from pathlib import Path
from uuid import uuid4
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest

from app.hardening.engine.evaluator import EvaluationSummary
from app.hardening.engine.entity_catalog import EntityCatalog
from app.hardening.exceptions import InvalidExecutionPayloadException
from app.hardening.models import ExecutionType, RuleScope, RuleSeverity
from app.hardening.service import HardeningService
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider


def test_backup_parser_and_evaluator_share_one_loaded_catalog():
    with patch.object(EntityCatalog, "load", wraps=EntityCatalog.load) as load:
        service = HardeningService(Mock())
        parser = service.backup_service._build_parser()
        another_parser = service.backup_service._build_parser()

    evaluator = service.backup_service.pipeline.evaluator
    assert load.call_count == 1
    assert parser.sections_profile is evaluator.field_resolver.sections_profile
    assert another_parser.sections_profile is parser.sections_profile


@pytest.mark.anyio
async def test_offline_audit_uses_shared_catalog_for_extraction_and_defaults():
    rule = SimpleNamespace(
        id=uuid4(), code="DEFAULT-1", name="Defaulted field",
        target_platform="fortigate", target_entity="alertemail/setting",
        scope=RuleScope.GLOBAL, compatibility={},
        rule_spec={"checks": [
            {"field": "severity", "operator": "equals", "value": "information"},
        ]},
        default_severity=RuleSeverity.MEDIUM,
    )
    repository = Mock()
    repository.get_all_active_rules = AsyncMock(return_value=[rule])
    service = HardeningService(repository)
    result = await service.evaluate_backup_file(
        file_content=(
            "#config-version=FGT60F-7.4.12-FW-build2902-250101:opmode=0:vdom=0:user=admin\n"
            "config alertemail setting\nend\n"
        ),
        target_vdom="global",
    )
    assert result["findings"][0]["status"] == "PASSED"
    assert result["findings"][0]["defaulted_fields"] == {
        "alertemail/setting.severity": "information",
    }





@pytest.mark.anyio
@pytest.mark.anyio
async def test_backup_audit_executes_catalog_rule_against_cli_configuration():
    benchmark_path = (
        Path(__file__).resolve().parents[3]
        / "app"
        / "hardening"
        / "benchmarks"
        / "cis"
        / "fortigate_7.4x_v1.0.1.json"
    )
    benchmark = json.loads(benchmark_path.read_text(encoding="utf-8"))
    rule_data = next(item for item in benchmark["rules"] if item["id"] == "CIS-2.1.1")
    rule_data["default_severity"] = RuleSeverity[rule_data["default_severity"]]
    rule_data["scope"] = RuleScope[rule_data["scope"]]
    rule_data["code"] = rule_data.pop("id")
    rule = SimpleNamespace(id=uuid4(), **rule_data)
    repository = Mock()
    repository.get_all_active_rules = AsyncMock(return_value=[rule])
    service = HardeningService(repository)

    result = await service.evaluate_backup_file(
        file_content="""
        #config-version=FGT60F-7.4.3-build1639-240101:vdom=1
        config system global
            set pre-login-banner enable
        end
        """
    )

    assert result["device_info"]["firmware_version"] == "7.4.3"
    assert result["total_passed"] == 1
    assert result["total_failed"] == 0
    assert result["total_rules_evaluated"] == 1
    assert result["findings"][0]["rule_id"] == rule.id
    assert result["findings"][0]["rule_code"] == "CIS-2.1.1"


@pytest.mark.anyio
async def test_backup_audit_reports_default_values_used_for_missing_fields():
    rule = SimpleNamespace(
        id=uuid4(),
        code="DEFAULT-1",
        name="Defaulted field",
        target_platform="fortigate",
        target_entity="alertemail/setting",
        scope=RuleScope.GLOBAL,
        compatibility={"platforms": ["fortigate"]},
        rule_spec={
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
        default_severity=RuleSeverity.MEDIUM,
    )
    repository = Mock()
    repository.get_all_active_rules = AsyncMock(return_value=[rule])
    service = HardeningService(repository)

    result = await service.evaluate_backup_file(
        file_content=(
            "#config-version=FGT60F-7.4.12-FW-build2902-250101:opmode=0:vdom=0:user=admin\n"
            "config alertemail setting\nend\n"
        )
    )

    assert result["total_passed"] == 1
    assert result["findings"][0]["defaulted_fields"] == {
        "alertemail/setting.severity": "information"
    }


@pytest.mark.anyio
async def test_backup_audit_reports_incompatible_hardware_as_not_applicable():
    repository = Mock()
    rule = SimpleNamespace(
        id=uuid4(),
        code="CIS-5.1.4",
        name="Local disk required",
        target_platform="fortigate",
        target_entity="system/global",
        scope=RuleScope.GLOBAL,
        compatibility={
            "min_version": "7.0.0",
            "platforms": ["fortigate"],
            "required_capabilities": ["has_local_disk"],
        },
        rule_spec={"type": "single_record", "target_path": "results"},
        default_severity=RuleSeverity.HIGH,
    )
    repository.get_all_active_rules = AsyncMock(return_value=[rule])
    service = HardeningService(repository)

    result = await service.evaluate_backup_file(
        file_content=(
            "#config-version=FGT60F-7.4.3-build1639-240101:vdom=1\n"
            "config system global\nend\n"
        )
    )

    assert result["total_not_applicable"] == 1
    assert result["total_rules_evaluated"] == 1
    assert result["findings"][0]["rule_id"] == rule.id
    assert result["findings"][0]["rule_code"] == "CIS-5.1.4"
    assert result["findings"][0]["status"] == "NOT_APPLICABLE"
    assert "capacidades requeridas" in result["findings"][0]["reason"]

