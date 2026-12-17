from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.devices.schemas import DeviceInterfaceCreate
from app.hardening.models import ExecutionType, FindingStatus, RuleScope
from app.hardening.repository import HardeningRepository
from app.hardening.schemas import AuditConnectionConfig
from app.hardening.services.rule_resolver import HardeningRuleResolver
from tests.support.factories.hardening_factory import HardeningFactory


@pytest.mark.parametrize(
    "has_disk,model,management,expected",
    [
        (True, "FortiGate 100F", True, True),
        (False, "FortiGate 100F", True, False),
        (None, "FortiGate 100F", True, False),
        (True, "FortiGate 60F", True, False),
        (True, None, True, False),
        (True, "FortiGate 100F", False, False),
    ],
)
def test_live_applicability_uses_persisted_model_disk_and_management_interfaces(
    has_disk, model, management, expected
):
    resolver = HardeningRuleResolver(SimpleNamespace())
    rule = HardeningFactory.build_rule(
        scope=RuleScope.GLOBAL,
        target_entity="system/interface",
        compatibility={
            "hardware_models": ["fortigate 100f"],
            "required_capabilities": ["has_local_disk", "has_dedicated_mgmt"],
        },
    )
    device = AuditConnectionConfig(
        host="192.0.2.1", port=443, token="test-token", vdom="global",
        fortios_version="7.4.2", has_disk=has_disk, hardware_model=model,
        serial_number="FG100FTK22000456",
        has_dedicated_mgmt=True,
        interfaces=[DeviceInterfaceCreate(
            name="dedicated-port", type="physical", is_management=management
        )],
        api_capabilities={"system/interface": {
            "endpoint": "cmdb/system/interface", "scope_context": "vdom", "params": {}
        }},
    )
    applicable, findings = resolver.filter_for_device([rule], device, True)
    assert applicable == ([rule] if expected else [])
    assert len(findings) == (0 if expected else 1)
    if findings:
        assert findings[0]["status"] is FindingStatus.NOT_APPLICABLE
        assert findings[0]["reason"]
        assert findings[0]["rule_description"] == rule.description
        assert findings[0]["scope"] == rule.scope


@pytest.mark.anyio
async def test_adhoc_resolves_rules_from_different_standards_together():
    selected_rules = [
        SimpleNamespace(id="CIS-VDOM-1", standard="CIS", is_active=True),
        SimpleNamespace(id="BP-VDOM-1", standard="FORTINET_BP", is_active=True),
    ]
    repository = SimpleNamespace(
        get_rules_by_ids=AsyncMock(return_value=selected_rules)
    )
    resolver = HardeningRuleResolver(repository)

    resolved = await resolver.resolve(
        execution_type=ExecutionType.CUSTOM_ADHOC,
        adhoc_rule_ids=["CIS-VDOM-1", "BP-VDOM-1"],
        standard="CIS",
    )

    repository.get_rules_by_ids.assert_awaited_once_with(
        ["CIS-VDOM-1", "BP-VDOM-1"]
    )
    assert {rule.id for rule in resolved} == {"CIS-VDOM-1", "BP-VDOM-1"}
    assert {rule.standard for rule in resolved} == {"CIS", "FORTINET_BP"}


@pytest.mark.integration
@pytest.mark.anyio
async def test_full_standard_rules_exclude_disabled_profiles(db_session):
    enabled_profile = await HardeningFactory.create_profile(
        db_session,
        standard="CIS",
        is_enabled=True,
    )
    disabled_profile = await HardeningFactory.create_profile(
        db_session,
        standard="CIS",
        is_enabled=False,
    )
    enabled_rule = await HardeningFactory.create_rule(
        db_session,
        profile=enabled_profile,
        standard="CIS",
    )
    disabled_rule = await HardeningFactory.create_rule(
        db_session,
        profile=disabled_profile,
        standard="CIS",
    )

    rules = await HardeningRepository(db_session).get_all_active_rules(
        standard="CIS"
    )

    assert enabled_rule.id in {rule.id for rule in rules}
    assert disabled_rule.id not in {rule.id for rule in rules}
