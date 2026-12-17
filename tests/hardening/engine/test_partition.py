from copy import deepcopy

import pytest

from app.hardening.engine.pipeline import AuditEvaluationPipeline
from app.hardening.engine.partition import filter_partition_resources
from app.hardening.exporters.base import finding_fields
from app.hardening.models import RuleScope
from app.hardening.schemas import FindingResponse
from app.hardening.services.rule_resolver import HardeningRuleResolver
from tests.support.factories.hardening_factory import HardeningFactory


@pytest.mark.unit
@pytest.mark.parametrize("indexed", [False, True])
@pytest.mark.parametrize("require_owner", [False, True])
@pytest.mark.parametrize("partition_key", ["vdom", "adom", "system"])
def test_partition_filter_preserves_shape_and_does_not_mutate_input(
    indexed, require_owner, partition_key
):
    records = [
        {"name": "local", partition_key: "CONTABLE"},
        {"name": "foreign", partition_key: "root"},
        {"name": "scoped-without-owner"},
    ]
    data = {item["name"]: item for item in records} if indexed else records
    original = deepcopy(data)

    filtered = filter_partition_resources(
        data, "CONTABLE", require_owner=require_owner, partition_key=partition_key
    )
    values = list(filtered.values()) if indexed else filtered

    assert [item["name"] for item in values] == (
        ["local"] if require_owner else ["local", "scoped-without-owner"]
    )
    assert data == original


@pytest.mark.unit
def test_vdom_names_are_not_case_folded_or_assigned_to_root():
    assert filter_partition_resources([{"vdom": "ROOT"}], "root") == []
    assert filter_partition_resources([{"vdom": "root"}], "MISSING") == []


@pytest.mark.unit
def test_scoped_single_record_without_owner_is_preserved():
    assert filter_partition_resources({"status": "disable"}, "root") == {"status": "disable"}


@pytest.mark.unit
@pytest.mark.parametrize("partition_key", ["vdom", "adom", "system"])
def test_single_record_uses_configured_partition_key(partition_key):
    record = {partition_key: "local", "status": "enable"}
    assert filter_partition_resources(
        record, "local", partition_key=partition_key
    ) == record
    assert filter_partition_resources(
        record, "foreign", partition_key=partition_key
    ) == {}


@pytest.mark.unit
def test_custom_partition_key_does_not_filter_by_vdom():
    record = {"vdom": "foreign", "adom": "local"}
    assert filter_partition_resources(record, "local", partition_key="adom") == record


@pytest.mark.unit
def test_incompatible_vdom_rules_do_not_generate_global_findings():
    rule = HardeningFactory.build_rule(
        scope=RuleScope.VDOM, compatibility={"min_version": "7.4.0"}
    )
    pipeline = AuditEvaluationPipeline()

    assert pipeline.filter_rules(
        [rule], fw_version="7.2.8", hw_profile=None, is_global_scope=True
    ) == ([], [])
    applicable, findings = pipeline.filter_rules(
        [rule], fw_version="7.2.8", hw_profile=None, is_global_scope=False
    )
    assert applicable == []
    assert len(findings) == 1
    offline = findings[0]
    live = HardeningRuleResolver.not_applicable(rule, offline["reason"])
    assert offline["details"]["finding_translation"] == offline["reason"]
    assert offline["details"]["evidence_summary"] == "Firmware: 7.2.8"
    assert live["details"]["finding_translation"] == offline["reason"]
    assert "evidence_summary" not in live["details"]
    assert "current_value" not in offline and "current_value" not in live
    response = FindingResponse.model_validate(offline)
    assert dict(finding_fields(response))["Evidencia técnica"] == "Firmware: 7.2.8"
