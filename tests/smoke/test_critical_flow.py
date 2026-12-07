import uuid
from unittest.mock import AsyncMock

import pytest

from app.clients.api import ClientsAPI
from app.devices.schemas import ConnectivityCheckResult, DeviceCreate
from app.devices.service import DeviceService
from app.hardening.models import ExecutionType, RuleScope, RuleSeverity
from app.hardening.repository import HardeningRepository
from app.hardening.service import HardeningService
from tests.support.factories.client_factory import ClientFactory
from tests.support.factories.hardening_factory import HardeningFactory
from tests.support.fakes.fake_fortinet_client import FakeFortinetClient


class FakeFortinetProber:
    def __init__(self, client: FakeFortinetClient) -> None:
        self.client = client

    async def probe(self, host: str, port: int, api_token: str):
        await self.client.get("api/v2/monitor/system/status")
        return ConnectivityCheckResult(
            is_reachable=True,
            serial_number="FGT-SMOKE-0001",
            vdom_mode="standalone",
            detected_version="7.2.8",
        )


@pytest.mark.smoke
@pytest.mark.anyio
async def test_client_device_offline_audit_report_flow(db_session):
    client = await ClientFactory.create(db_session, name="Smoke Flow Client")
    fake_fortinet = FakeFortinetClient(
        responses={
            "api/v2/monitor/system/status": {
                "serial": "FGT-SMOKE-0001",
                "version": "v7.2.8",
            }
        }
    )
    device_service = DeviceService(
        db=db_session,
        clients_api=ClientsAPI(db_session),
        prober=FakeFortinetProber(fake_fortinet),
        live_auditor=AsyncMock(
            audit_registered_device=AsyncMock(return_value=uuid.uuid4())
        ),
    )
    device = await device_service.create_device(
        DeviceCreate(
            name="Smoke Flow Firewall",
            host="192.0.2.10",
            port=443,
            api_token="smoke-test-api-token",
            fortios_version="7.2",
            client_id=client.id,
        )
    )

    rule = await HardeningFactory.create_rule(
        db_session,
        standard="SMOKE",
        scope=RuleScope.GLOBAL,
        default_severity=RuleSeverity.HIGH,
        target_entity="system/global",
        rule_spec={
            "type": "single_record",
            "target_path": "results",
            "checks": [
                {
                    "field": "hostname",
                    "operator": "equals",
                    "expected": "Smoke-FW",
                }
            ],
        },
    )
    backup = """#config-version=FG100E-7.2.8-build1234:vdom=0
config system global
    set hostname "Smoke-FW"
end
"""
    hardening_service = HardeningService(HardeningRepository(db_session))
    audit_result = await hardening_service.evaluate_backup_file(
        file_content=backup,
        standard="SMOKE",
        is_global=True,
    )

    assert fake_fortinet.requests == [
        {
            "method": "GET",
            "endpoint": "api/v2/monitor/system/status",
            "params": {},
        }
    ]
    assert audit_result["total_passed"] == 1, audit_result
    assert audit_result["findings"][0]["rule_id"] == rule.id

    repository = HardeningRepository(db_session)
    report = await repository.save_audit_report(
        execution_type=ExecutionType.FULL_STANDARD,
        score=audit_result["score"],
        total_passed=audit_result["total_passed"],
        total_partial=audit_result["total_partial"],
        total_failed=audit_result["total_failed"],
        total_not_applicable=audit_result["total_not_applicable"],
        findings_data=audit_result["findings"],
        firmware_version_evaluated=audit_result["device_info"]["firmware_version"],
        device_id=device.id,
    )
    persisted_report = await repository.get_report_by_id(report.id)

    assert persisted_report is not None
    assert persisted_report.device_id == device.id
    assert persisted_report.score == audit_result["score"]
    assert len(persisted_report.findings) == 1
