import builtins
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.clients.api import ClientsAPI
from app.core.rbac.context import AuthenticatedUser
from app.devices.api import DevicesAPI
from app.devices.dependencies import HardeningConfigAuditor, HardeningConfigInspector
from app.devices.models import Device
from app.devices.service import DeviceService
from app.hardening.api import HardeningAPI
from app.hardening.exceptions import (
    BackupDeviceMismatchException,
    InvalidExecutionPayloadException,
)
from app.hardening.models import (
    AuditReport,
    ExecutionType,
    FindingStatus,
    HardeningProfile,
    ProfileType,
    RuleScope,
    RuleSeverity,
)
from app.hardening.repository import HardeningRepository
from app.hardening.schemas import BackupAuditResponse
from app.hardening.service import HardeningService
from app.infrastructure.brokers.factory import get_event_publisher
from app.main import app
from tests.support.factories.client_factory import ClientFactory
from tests.support.factories.hardening_factory import HardeningFactory
from tests.support.factories.user_factory import UserFactory
from tests.hardening.parsers.test_vdom_isolation import MULTI_VDOM_BACKUP


@pytest.mark.integration
@pytest.mark.anyio
async def test_backup_audit_evaluates_volatile_configuration_without_disk_or_db_persistence(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
):
    standard = "VOLATILE-" + __import__("uuid").uuid4().hex[:10]
    rule = await HardeningFactory.create_rule(
        db_session,
        standard=standard,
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
                    "expected": "volatile-firewall",
                }
            ],
        },
    )
    report_count_before = await db_session.scalar(
        select(func.count(AuditReport.id))
    )
    filesystem_writes: list[tuple[str, str]] = []
    original_path_open = Path.open
    original_builtin_open = builtins.open

    def tracked_path_open(path, mode="r", *args, **kwargs):
        if any(flag in mode for flag in ("w", "a", "x", "+")):
            filesystem_writes.append((str(path), mode))
        return original_path_open(path, mode, *args, **kwargs)

    def tracked_builtin_open(file, mode="r", *args, **kwargs):
        if any(flag in mode for flag in ("w", "a", "x", "+")):
            filesystem_writes.append((str(file), mode))
        return original_builtin_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", tracked_path_open)
    monkeypatch.setattr(builtins, "open", tracked_builtin_open)
    monkeypatch.setattr(
        Path,
        "write_text",
        lambda *_args, **_kwargs: pytest.fail("Offline audit attempted to write a file"),
    )
    monkeypatch.setattr(
        Path,
        "write_bytes",
        lambda *_args, **_kwargs: pytest.fail("Offline audit attempted to write a file"),
    )

    content = """#config-version=FGT60F-7.2.8-build1234:vdom=0
config system global
    set hostname "volatile-firewall"
end
"""
    repository = HardeningRepository(db_session)
    service = HardeningService(repository)

    result = await service.evaluate_backup_file(
        file_content=content,
        standard=standard,
        is_global=True,
    )

    report_count_after = await db_session.scalar(
        select(func.count(AuditReport.id))
    )
    queried_rule = await db_session.get(type(rule), rule.id)

    assert result["device_info"]["model"] == "FGT60F"
    assert result["total_passed"] == 1
    assert result["total_failed"] == 0
    assert result["findings"][0]["rule_id"] == rule.id
    assert result["findings"][0]["status"].value == "PASSED"
    assert result["findings"][0]["scope"] == RuleScope.GLOBAL
    assert result["findings"][0]["partition_name"] is None
    assert filesystem_writes == []
    assert report_count_after == report_count_before
    assert queried_rule is rule


@pytest.mark.unit
@pytest.mark.anyio
async def test_full_backup_evaluates_current_rules_per_vdom():
    rule = HardeningFactory.build_rule(
        scope=RuleScope.VDOM,
        target_entity="firewall/policy",
        rule_spec={
            "quantifier": "all",
            "checks": [{"field": "action", "operator": "equals", "value": "accept"}],
        },
    )
    repository = SimpleNamespace(get_all_active_rules=AsyncMock(return_value=[rule]))

    result = await HardeningService(repository).evaluate_backup_file(
        file_content=MULTI_VDOM_BACKUP,
    )

    root, contable = result["vdom_reports"]
    assert root["vdom_name"] == "root"
    assert root["total_passed"] == 1
    assert contable["vdom_name"] == "CONTABLE"
    assert contable["total_failed"] == 1


@pytest.mark.unit
@pytest.mark.anyio
async def test_backup_reports_seven_of_eight_zones_as_partial():
    rule = HardeningFactory.build_rule(
        scope=RuleScope.VDOM,
        target_entity="system/zone",
        rule_spec={
            "checks": [{"field": "intrazone", "operator": "equals", "value": "deny"}],
            "remediation": "set intrazone deny",
        },
    )
    repository = SimpleNamespace(get_all_active_rules=AsyncMock(return_value=[rule]))
    zones = "\n".join(
        f'edit "zone{index}"\nset intrazone {"deny" if index < 7 else "allow"}\nnext'
        for index in range(8)
    )
    backup = (
        "#config-version=FGT60F-7.2.8-build1234:vdom=1\n"
        f'config vdom\nedit "root"\nconfig system zone\n{zones}\nend\nnext\nend\n'
    )
    result = await HardeningService(repository).evaluate_backup_file(file_content=backup)
    assert (result["total_partial"], result["total_failed"], result["score"]) == (1, 0, 87.5)
    assert result["vdom_reports"][0]["total_partial"] == 1
    finding = result["findings"][0]
    assert finding["status"] is FindingStatus.PARTIAL
    assert finding["remediation_cmd"] not in finding["details"]["finding_translation"]
    response = BackupAuditResponse.model_validate(result).model_dump(mode="json")
    assert response["total_partial"] == response["vdom_reports"][0]["total_partial"] == 1
    assert response["findings"][0]["status"] == "PARTIAL"


@pytest.mark.unit
@pytest.mark.anyio
async def test_full_backup_evaluates_each_vdom_using_its_interfaces():
    rule = HardeningFactory.build_rule(
        scope=RuleScope.VDOM,
        target_entity="system/interface",
        rule_spec={
            "type": "collection",
            "checks": [{
                "field": "allowaccess", "operator": "disjoint_tokens",
                "forbidden": ["http", "https"],
            }],
        },
    )
    repository = SimpleNamespace(
        get_all_active_rules=AsyncMock(return_value=[rule])
    )

    result = await HardeningService(repository).evaluate_backup_file(
        file_content=MULTI_VDOM_BACKUP,
    )

    assert [report["vdom_name"] for report in result["vdom_reports"]] == ["root", "CONTABLE"]
    root, contable = result["vdom_reports"]
    assert root["total_passed"] == 1
    assert contable["total_failed"] == 1
    assert result["total_rules_evaluated"] == 2
    assert "root-port" not in contable["findings"][0]["details"]["evidence_summary"]
    assert root["findings"][0]["partition_name"] == "root"
    assert contable["findings"][0]["partition_name"] == "CONTABLE"
    assert all(finding["scope"] == RuleScope.VDOM for finding in result["findings"])
    assert [finding["partition_name"] for finding in result["findings"]] == ["root", "CONTABLE"]


@pytest.mark.unit
@pytest.mark.anyio
async def test_single_vdom_backup_preserves_partition_name():
    rule = HardeningFactory.build_rule(
        scope=RuleScope.VDOM,
        target_entity="system/interface",
        rule_spec={
            "type": "collection",
            "checks": [{
                "field": "allowaccess", "operator": "disjoint_tokens",
                "forbidden": ["http", "https"],
            }],
        },
    )
    repository = SimpleNamespace(get_all_active_rules=AsyncMock(return_value=[rule]))
    result = await HardeningService(repository).evaluate_backup_file(
        file_content=MULTI_VDOM_BACKUP, target_vdom="CONTABLE",
    )
    assert result["device_info"]["scope_evaluated"] == "VDOM"
    assert result["findings"][0]["partition_name"] == "CONTABLE"
    assert result["findings"][0]["scope"] == RuleScope.VDOM


@pytest.mark.unit
@pytest.mark.anyio
async def test_standalone_backup_with_global_vdom_header_evaluates_global_and_root():
    """FortiOS escribe '#global_vdom=1' también en backups standalone (vdom=0)."""
    global_rule = HardeningFactory.build_rule(
        scope=RuleScope.GLOBAL,
        target_entity="system/global",
        rule_spec={
            "type": "single_record",
            "target_path": "results",
            "checks": [{"field": "hostname", "operator": "equals", "expected": "offline-audit-fw"}],
        },
    )
    vdom_rule = HardeningFactory.build_rule(
        scope=RuleScope.VDOM,
        target_entity="system/interface",
        rule_spec={
            "type": "collection",
            "checks": [{
                "field": "allowaccess", "operator": "disjoint_tokens",
                "forbidden": ["http", "https"],
            }],
        },
    )
    repository = SimpleNamespace(
        get_all_active_rules=AsyncMock(return_value=[global_rule, vdom_rule])
    )
    file_content = STANDALONE_DEVICE_CONF.replace(
        ":user=admin\n", ":user=admin\n#conf_file_ver=1\n#buildno=1639\n#global_vdom=1\n", 1
    )

    result = await HardeningService(repository).evaluate_backup_file(file_content=file_content)

    assert result["device_info"]["scope_evaluated"] == "FULL_BACKUP"
    assert result["global_report"]["total_passed"] == 1
    assert [report["vdom_name"] for report in result["vdom_reports"]] == ["root"]
    assert result["vdom_reports"][0]["total_passed"] == 1
    assert [(f["scope"], f["partition_name"]) for f in result["findings"]] == [
        (RuleScope.GLOBAL, None),
        (RuleScope.VDOM, "root"),
    ]


# --- Auditorías persistidas de dispositivos registrados desde archivo .conf ---

OFFLINE_DEVICE_SERIAL = "FGT60FTK2209B001"
OFFLINE_DEVICE_CONF = """#config-version=FGT60F-7.2.8-FW-build1639-240129:opmode=0:vdom=1:user=admin
config global
    config system global
        set alias "FGT60FTK2209B001"
        set hostname "offline-audit-fw"
    end
    config system interface
        edit "root-port"
            set vdom "root"
            set allowaccess ssh
        next
        edit "contable-port"
            set vdom "CONTABLE"
            set allowaccess https
        next
    end
end
config vdom
    edit "root"
        config firewall policy
            edit 1
                set action accept
            next
        end
    next
    edit "CONTABLE"
        config firewall policy
            edit 2
                set action deny
            next
        end
    next
end
"""

STANDALONE_DEVICE_CONF = """#config-version=FGT60F-7.2.8-FW-build1639-240129:opmode=0:vdom=0:user=admin
config system global
    set alias "FGT60FTK2209B001"
    set hostname "offline-audit-fw"
end
config system interface
    edit "root-port"
        set vdom "root"
        set allowaccess ssh
    next
end
"""


@pytest.mark.unit
@pytest.mark.anyio
@pytest.mark.parametrize("registered_name", ["default", "root"])
@pytest.mark.parametrize("explicit_owner", [True, False])
async def test_standalone_backup_audit_evaluates_registered_root(
    registered_name: str, explicit_owner: bool,
):
    global_rule = HardeningFactory.build_rule(
        scope=RuleScope.GLOBAL,
        target_entity="system/global",
        rule_spec={
            "type": "single_record",
            "target_path": "results",
            "checks": [{
                "field": "hostname", "operator": "equals", "expected": "offline-audit-fw",
            }],
        },
    )
    vdom_rule = HardeningFactory.build_rule(
        scope=RuleScope.VDOM,
        target_entity="system/interface",
        rule_spec={
            "type": "collection",
            "checks": [{
                "field": "allowaccess", "operator": "disjoint_tokens",
                "forbidden": ["http", "https"],
            }],
        },
    )
    rules = [global_rule, vdom_rule]
    partition_id = uuid.uuid4()

    async def save_report(**kwargs):
        return HardeningFactory.build_report(
            score=kwargs["score"],
            findings=[
                HardeningFactory.build_finding(
                    rule=next(rule for rule in rules if rule.id == finding["rule_id"]),
                    partition_id=finding["partition_id"],
                    partition_name=finding["partition_name"],
                    status=finding["status"],
                )
                for finding in kwargs["findings_data"]
            ],
        )

    repository = SimpleNamespace(
        get_all_active_rules=AsyncMock(return_value=rules),
        save_audit_report=AsyncMock(side_effect=save_report),
        build_audit_report=AsyncMock(side_effect=save_report),
    )
    file_content = STANDALONE_DEVICE_CONF
    if not explicit_owner:
        file_content = file_content.replace('        set vdom "root"\n', "")
    result = await HardeningService(repository).execute_device_backup_audit(
        file_content=file_content,
        device_id=uuid.uuid4(),
        partition_targets=[(partition_id, registered_name)],
        has_partitions_enabled=False,
    )

    findings = repository.build_audit_report.call_args.kwargs["findings_data"]
    assert [(f["rule_id"], f["partition_id"], f["partition_name"]) for f in findings] == [
        (global_rule.id, None, None),
        (vdom_rule.id, partition_id, "root"),
    ]
    assert all(f["status"] is FindingStatus.PASSED for f in findings)
    assert result["global_chassis_report"]["total_passed"] == 1
    assert len(result["global_chassis_report"]["findings"]) == 1
    assert len(result["partition_reports"]) == 1
    root_report = result["partition_reports"][0]
    assert root_report["partition_id"] == partition_id
    assert root_report["partition_name"] == "root"
    assert root_report["total_passed"] == 1
    assert len(root_report["findings"]) == 1
    repository.build_audit_report.assert_awaited_once()
    repository.save_audit_report.assert_not_awaited()


def _conf_for_serial(serial: str) -> str:
    return OFFLINE_DEVICE_CONF.replace(OFFLINE_DEVICE_SERIAL, serial)


async def _register_offline_device(
    db_session: AsyncSession, client_id: uuid.UUID, serial: str = OFFLINE_DEVICE_SERIAL
):
    service = DeviceService(
        db=db_session,
        clients_api=ClientsAPI(db_session),
        prober=AsyncMock(),
        config_inspector=HardeningConfigInspector(),
    )
    device, _, _ = await service.register_device_from_config(
        file_content=_conf_for_serial(serial), client_id=client_id
    )
    return device


async def _create_offline_profile(db_session: AsyncSession, **profile_overrides):
    profile = await HardeningFactory.create_profile(
        db_session, name=f"Offline profile {uuid.uuid4().hex[:6]}", **profile_overrides
    )
    global_rule = await HardeningFactory.create_rule(
        db_session,
        profile=profile,
        scope=RuleScope.GLOBAL,
        default_severity=RuleSeverity.HIGH,
        target_entity="system/global",
        rule_spec={
            "type": "single_record",
            "target_path": "results",
            "checks": [
                {"field": "hostname", "operator": "equals", "expected": "offline-audit-fw"}
            ],
        },
    )
    vdom_rule = await HardeningFactory.create_rule(
        db_session,
        profile=profile,
        scope=RuleScope.VDOM,
        target_entity="system/interface",
        rule_spec={
            "type": "collection",
            "checks": [{
                "field": "allowaccess", "operator": "disjoint_tokens",
                "forbidden": ["http", "https"],
            }],
        },
    )
    await db_session.refresh(profile, ["rules"])
    return profile, global_rule, vdom_rule


async def _persist_offline_device_snapshot(db_session: AsyncSession, device_id, profile_id):
    """Snapshot persistido como en el registro/actualizacion del dispositivo (persist=True)."""
    target = await DevicesAPI(db_session).get_backup_audit_target(device_id)
    assert target is not None
    service = HardeningService(HardeningRepository(db_session))
    return await service.backup_service.audit_device_backup(
        file_content=_conf_for_serial(target.serial_number),
        device_id=device_id,
        partition_targets=target.partitions,
        has_partitions_enabled=target.has_partitions_enabled,
        profile_id=profile_id,
        persist=True,
    )


@pytest.mark.integration
@pytest.mark.anyio
async def test_device_backup_audit_is_volatile_and_persists_only_device_snapshots(
    db_session: AsyncSession,
):
    client = await ClientFactory.create(db_session)
    device = await _register_offline_device(db_session, client.id)
    profile, global_rule, vdom_rule = await _create_offline_profile(db_session)
    partitions = {
        name: partition_id
        for partition_id, name in (
            await DevicesAPI(db_session).get_backup_audit_target(device.id)
        ).partitions
    }
    executed_by = (await UserFactory.create_user(db_session)).id

    target = await DevicesAPI(db_session).get_backup_audit_target(device.id)
    service = HardeningService(HardeningRepository(db_session))
    audit_args = dict(
        file_content=OFFLINE_DEVICE_CONF,
        device_id=device.id,
        partition_targets=target.partitions,
        has_partitions_enabled=target.has_partitions_enabled,
        profile_id=profile.id,
        executed_by=executed_by,
    )
    reports_before = await db_session.scalar(
        select(func.count(AuditReport.id)).where(AuditReport.device_id == device.id)
    )

    # Auditoria por archivo del modulo Hardening: devuelve el informe sin guardar historial.
    volatile = await service.execute_device_backup_audit(**audit_args)
    assert {p["partition_name"] for p in volatile["partition_reports"]} == {"root", "CONTABLE"}
    assert volatile["global_chassis_report"]["profile_name"] == profile.name
    assert await db_session.scalar(
        select(func.count(AuditReport.id)).where(AuditReport.device_id == device.id)
    ) == reports_before
    assert await HardeningAPI(db_session).get_latest_snapshot(device.id) is None

    # Registro/actualizacion del dispositivo: unico flujo que persiste el snapshot.
    result = await service.backup_service.audit_device_backup(**audit_args, persist=True)

    reports = (
        await db_session.scalars(
            select(AuditReport).where(AuditReport.device_id == device.id)
        )
    ).all()
    assert len(reports) == 1
    report = await HardeningRepository(db_session).get_report_by_id(reports[0].id)
    assert report.id == result["id"]
    assert report.partition_id is None
    assert report.execution_type is ExecutionType.ASSIGNED_PROFILE
    assert report.firmware_version_evaluated == "7.2.8"
    assert report.executed_by == executed_by
    assert report.profile_snapshot["name"] == profile.name
    assert all(finding.rule_snapshot["code"] for finding in report.findings)

    by_scope = {
        (finding.partition_name, finding.rule_id): finding for finding in report.findings
    }
    assert by_scope[(None, global_rule.id)].status is FindingStatus.PASSED
    assert by_scope[(None, global_rule.id)].partition_id is None
    assert by_scope[("root", vdom_rule.id)].status is FindingStatus.PASSED
    assert by_scope[("root", vdom_rule.id)].partition_id == partitions["root"]
    assert by_scope[("CONTABLE", vdom_rule.id)].status is FindingStatus.FAILED
    assert by_scope[("CONTABLE", vdom_rule.id)].partition_id == partitions["CONTABLE"]
    assert report.total_passed + report.total_failed + (
        report.total_not_applicable
    ) == len(report.findings)
    assert {p["partition_name"] for p in result["partition_reports"]} == {"root", "CONTABLE"}
    latest = await HardeningAPI(db_session).get_latest_snapshot(device.id)
    assert latest is not None and latest.id == report.id


@pytest.mark.integration
@pytest.mark.anyio
async def test_partition_backup_audit_returns_scoped_report_without_persisting(
    db_session: AsyncSession,
):
    client = await ClientFactory.create(db_session)
    device = await _register_offline_device(db_session, client.id)
    profile, _, vdom_rule = await _create_offline_profile(db_session)
    partition_id, partition_name = next(
        item
        for item in (await DevicesAPI(db_session).get_backup_audit_target(device.id)).partitions
        if item[1] == "CONTABLE"
    )
    reports_before = await db_session.scalar(select(func.count(AuditReport.id)))

    report = await HardeningService(
        HardeningRepository(db_session)
    ).execute_partition_backup_audit(
        file_content=OFFLINE_DEVICE_CONF,
        device_id=device.id,
        partition_id=partition_id,
        partition_name=partition_name,
        profile_id=profile.id,
    )

    assert report.device_id == device.id
    assert report.partition_id == partition_id
    assert report.firmware_version_evaluated == "7.2.8"
    assert report.profile_snapshot["name"] == profile.name
    vdom_findings = [f for f in report.findings if f.rule_id == vdom_rule.id]
    assert [(f.status, f.partition_id, f.partition_name) for f in vdom_findings] == [
        (FindingStatus.FAILED, partition_id, "CONTABLE")
    ]
    assert await db_session.scalar(select(func.count(AuditReport.id))) == reports_before


@pytest.mark.integration
@pytest.mark.anyio
async def test_device_backup_audit_rejects_unregistered_partitions(db_session: AsyncSession):
    client = await ClientFactory.create(db_session)
    device = await _register_offline_device(db_session, client.id)
    profile, _, _ = await _create_offline_profile(db_session)
    root_only = [
        item
        for item in (await DevicesAPI(db_session).get_backup_audit_target(device.id)).partitions
        if item[1] == "root"
    ]
    reports_before = await db_session.scalar(select(func.count(AuditReport.id)))

    with pytest.raises(InvalidExecutionPayloadException, match="CONTABLE"):
        await HardeningService(HardeningRepository(db_session)).execute_device_backup_audit(
            file_content=OFFLINE_DEVICE_CONF,
            device_id=device.id,
            partition_targets=root_only,
            has_partitions_enabled=True,
            profile_id=profile.id,
        )

    assert await db_session.scalar(select(func.count(AuditReport.id))) == reports_before


@pytest.mark.integration
@pytest.mark.anyio
async def test_offline_device_reports_are_isolated_between_clients(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    technician = await UserFactory.create_user(
        db_session, email=f"offline-tech-{uuid.uuid4().hex}@example.com"
    )
    client_a = await ClientFactory.create(db_session, technicians=[technician])
    client_b = await ClientFactory.create(db_session)
    device_a = await _register_offline_device(db_session, client_a.id)
    device_b = await _register_offline_device(db_session, client_b.id, serial="FGT60FTK2209B002")
    profile, _, _ = await _create_offline_profile(db_session)
    report_a = await _persist_offline_device_snapshot(db_session, device_a.id, profile.id)
    report_b = await _persist_offline_device_snapshot(db_session, device_b.id, profile.id)

    previous_user = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=technician.id,
        email=technician.email,
        permissions={"hardening:read", "hardening:execute"},
    )
    try:
        listing = await async_client.get("/api/v1/hardening/reports")
        own_report = await async_client.get(f"/api/v1/hardening/reports/{report_a['id']}")
        foreign_report = await async_client.get(
            f"/api/v1/hardening/reports/{report_b['id']}"
        )
        foreign_snapshot = await async_client.get(
            f"/api/v1/hardening/devices/{device_b.id}/snapshot/latest"
        )
        foreign_audit = await async_client.post(
            "/api/v1/hardening/audit/backup/device",
            data={"device_id": str(device_b.id), "profile_id": str(profile.id)},
            files={"file": ("backup.conf", OFFLINE_DEVICE_CONF, "text/plain")},
        )
        own_audit = await async_client.post(
            "/api/v1/hardening/audit/backup/device",
            data={"device_id": str(device_a.id), "profile_id": str(profile.id)},
            files={"file": ("backup.conf", OFFLINE_DEVICE_CONF, "text/plain")},
        )
        # Backup de otro equipo cargado sobre el dispositivo propio.
        mismatched_audit = await async_client.post(
            "/api/v1/hardening/audit/backup/device",
            data={"device_id": str(device_a.id), "profile_id": str(profile.id)},
            files={
                "file": ("backup.conf", _conf_for_serial("FGT60FTK2209B002"), "text/plain")
            },
        )
    finally:
        if previous_user is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous_user

    listed_ids = {item["id"] for item in listing.json()}
    assert listing.status_code == 200
    assert str(report_a["id"]) in listed_ids
    assert str(report_b["id"]) not in listed_ids
    assert own_report.status_code == 200
    assert foreign_report.status_code in (403, 404)
    assert foreign_snapshot.status_code in (403, 404)
    assert foreign_audit.status_code == 403
    assert own_audit.status_code == 200, own_audit.text
    assert own_audit.json()["device_id"] == str(device_a.id)
    assert own_audit.json()["firmware_version_evaluated"] == "7.2.8"
    assert mismatched_audit.status_code == 409
    assert mismatched_audit.json()["error"]["code"] == "BACKUP_DEVICE_MISMATCH"
    assert await db_session.scalar(
        select(func.count(AuditReport.id)).where(AuditReport.device_id == device_a.id)
    ) == 1
    assert await db_session.scalar(
        select(func.count(AuditReport.id)).where(AuditReport.device_id == device_b.id)
    ) == 1


@pytest.mark.integration
@pytest.mark.anyio
async def test_backup_audit_rejects_file_from_another_device_and_allows_serialless_file(
    db_session: AsyncSession,
):
    client = await ClientFactory.create(db_session)
    device = await _register_offline_device(db_session, client.id)
    profile, _, _ = await _create_offline_profile(db_session)
    target = await DevicesAPI(db_session).get_backup_audit_target(device.id)
    assert target.serial_number == OFFLINE_DEVICE_SERIAL
    service = HardeningService(HardeningRepository(db_session))
    partition_id, partition_name = target.partitions[0]
    reports_before = await db_session.scalar(select(func.count(AuditReport.id)))

    with pytest.raises(BackupDeviceMismatchException) as device_exc:
        await service.execute_device_backup_audit(
            file_content=_conf_for_serial("FGT60FTK2209B999"),
            device_id=device.id,
            partition_targets=target.partitions,
            has_partitions_enabled=target.has_partitions_enabled,
            profile_id=profile.id,
            expected_serial=target.serial_number,
        )
    # El serial también se detecta desde el nombre del archivo.
    serialless_conf = OFFLINE_DEVICE_CONF.replace(
        f'        set alias "{OFFLINE_DEVICE_SERIAL}"\n', ""
    )
    with pytest.raises(BackupDeviceMismatchException):
        await service.execute_partition_backup_audit(
            file_content=serialless_conf,
            device_id=device.id,
            partition_id=partition_id,
            partition_name=partition_name,
            profile_id=profile.id,
            expected_serial=target.serial_number,
            filename="FGT60FTK2209B999_20260101.conf",
        )
    assert await db_session.scalar(select(func.count(AuditReport.id))) == reports_before

    # Sin serial en el archivo no hay evidencia de discrepancia: se permite.
    result = await service.execute_device_backup_audit(
        file_content=serialless_conf,
        device_id=device.id,
        partition_targets=target.partitions,
        has_partitions_enabled=target.has_partitions_enabled,
        profile_id=profile.id,
        expected_serial=target.serial_number,
        filename="backup.conf",
    )

    assert device_exc.value.status_code == 409
    assert device_exc.value.error_code == "BACKUP_DEVICE_MISMATCH"
    assert result["id"] is not None
    assert await db_session.scalar(select(func.count(AuditReport.id))) == reports_before


# --- Auditoría automática con perfiles del sistema al registrar el .conf ---

async def _isolate_system_profiles(db_session: AsyncSession):
    """Deshabilita perfiles del sistema sembrados y crea dos propios (más uno deshabilitado)."""
    await db_session.execute(
        update(HardeningProfile)
        .where(HardeningProfile.profile_type == ProfileType.SYSTEM)
        .values(is_enabled=False)
    )
    cis, *_ = await _create_offline_profile(
        db_session, profile_type=ProfileType.SYSTEM, standard="CIS"
    )
    best_practices, *_ = await _create_offline_profile(
        db_session, profile_type=ProfileType.SYSTEM, standard="FORTINET_BP"
    )
    disabled, *_ = await _create_offline_profile(
        db_session, profile_type=ProfileType.SYSTEM, is_enabled=False
    )
    custom, *_ = await _create_offline_profile(db_session)
    return [cis, best_practices], [disabled, custom]


def _auditing_service(db_session: AsyncSession, auditor=None) -> DeviceService:
    return DeviceService(
        db=db_session,
        clients_api=ClientsAPI(db_session),
        prober=AsyncMock(),
        config_inspector=HardeningConfigInspector(),
        config_auditor=auditor or HardeningConfigAuditor(db_session),
    )


@pytest.mark.integration
@pytest.mark.anyio
@pytest.mark.parametrize(
    "file_content, expected_names",
    [
        (OFFLINE_DEVICE_CONF, {"root", "CONTABLE"}),
        (STANDALONE_DEVICE_CONF, {"root"}),
    ],
    ids=["multivdom", "standalone"],
)
async def test_register_from_config_saves_one_snapshot_per_enabled_system_profile(
    db_session: AsyncSession,
    file_content: str,
    expected_names: set[str],
):
    client = await ClientFactory.create(db_session)
    system_profiles, skipped_profiles = await _isolate_system_profiles(db_session)
    executed_by = (await UserFactory.create_user(db_session)).id

    device, _, initial_audits = await _auditing_service(db_session).register_device_from_config(
        file_content=file_content, client_id=client.id, executed_by=executed_by
    )

    expected_ids = {profile.id for profile in system_profiles}
    assert {audit.profile_id for audit in initial_audits} == expected_ids
    reports = (
        await db_session.scalars(select(AuditReport).where(AuditReport.device_id == device.id))
    ).all()
    assert {report.profile_id for report in reports} == expected_ids
    assert not {report.profile_id for report in reports} & {p.id for p in skipped_profiles}
    assert {audit.report_id for audit in initial_audits} == {report.id for report in reports}

    partitions = {
        name: partition_id
        for partition_id, name in (
            await DevicesAPI(db_session).get_backup_audit_target(device.id)
        ).partitions
    }
    repository = HardeningRepository(db_session)
    for report in reports:
        full = await repository.get_report_by_id(report.id)
        profile = next(p for p in system_profiles if p.id == full.profile_id)
        assert full.partition_id is None
        assert full.execution_type is ExecutionType.ASSIGNED_PROFILE
        assert full.firmware_version_evaluated == "7.2.8"
        assert full.executed_by == executed_by
        assert full.profile_snapshot["name"] == profile.name
        assert {f.partition_name for f in full.findings} == {None} | expected_names
        assert {f.partition_id for f in full.findings if f.partition_name} == set(
            partitions.values()
        )
        root_finding = next(f for f in full.findings if f.partition_name == "root")
        assert root_finding.status is FindingStatus.PASSED
        assert root_finding.partition_id == partitions[
            "root" if device.has_partitions_enabled else "default"
        ]
        assert len(full.findings) == 1 + len(expected_names)
        assert all(f.rule_snapshot["code"] for f in full.findings)

    latest = await HardeningAPI(db_session).get_latest_snapshot(device.id)
    assert latest is not None and latest.id in {audit.report_id for audit in initial_audits}


@pytest.mark.integration
@pytest.mark.anyio
async def test_register_from_config_rolls_back_device_when_initial_audit_fails(
    db_session: AsyncSession,
):
    client = await ClientFactory.create(db_session)
    await _isolate_system_profiles(db_session)
    devices_before = await db_session.scalar(select(func.count(Device.id)))
    reports_before = await db_session.scalar(select(func.count(AuditReport.id)))
    real_auditor = HardeningConfigAuditor(db_session)

    class FailingAfterAuditAuditor:
        async def audit_registered_config(self, **kwargs):
            await real_auditor.audit_registered_config(**kwargs)
            raise InvalidExecutionPayloadException("Fallo simulado tras auditar")

    with pytest.raises(InvalidExecutionPayloadException):
        await _auditing_service(
            db_session, FailingAfterAuditAuditor()
        ).register_device_from_config(file_content=OFFLINE_DEVICE_CONF, client_id=client.id)

    assert await db_session.scalar(select(func.count(Device.id))) == devices_before
    assert await db_session.scalar(select(func.count(AuditReport.id))) == reports_before


@pytest.mark.integration
@pytest.mark.anyio
async def test_register_from_config_endpoint_returns_initial_system_audits(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    client = await ClientFactory.create(db_session)
    system_profiles, _ = await _isolate_system_profiles(db_session)
    user = await UserFactory.create_user(db_session)
    previous_user = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=user.id,
        email="offline-auto-audit@example.com",
        is_superuser=True,
        permissions={"devices:create"},
    )
    previous_publisher = app.dependency_overrides.get(get_event_publisher)
    app.dependency_overrides[get_event_publisher] = lambda: AsyncMock()
    try:
        response = await async_client.post(
            "/api/v1/devices/from-config",
            data={"client_id": str(client.id)},
            files={"file": ("backup.conf", OFFLINE_DEVICE_CONF, "text/plain")},
        )
    finally:
        if previous_publisher is None:
            app.dependency_overrides.pop(get_event_publisher, None)
        else:
            app.dependency_overrides[get_event_publisher] = previous_publisher
        if previous_user is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous_user

    assert response.status_code == 201, response.text
    audits = response.json()["initial_audits"]
    assert sorted(a["profile_name"] for a in audits) == sorted(p.name for p in system_profiles)
    assert all(0 <= a["score"] <= 100 for a in audits)
    device_id = uuid.UUID(response.json()["id"])
    assert await db_session.scalar(
        select(func.count(AuditReport.id)).where(AuditReport.device_id == device_id)
    ) == len(system_profiles)
