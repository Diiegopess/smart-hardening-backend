import uuid
from unittest.mock import AsyncMock, MagicMock, Mock

import pytest
from sqlalchemy import MetaData, create_engine, event, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.ext.compiler import compiles, deregister
from sqlalchemy.orm import Session

from app.clients.models import Client
from app.devices.exceptions import DeviceNotFoundError
from app.devices.models import Device, DeviceInterface, DevicePartition, InterfaceType
from app.devices.repository import DeviceRepository
from app.devices.schemas import ConnectivityCheckResult, DeviceCreate, DeviceInterfaceCreate
from app.devices.service import DeviceService
from app.devices.api import DevicesAPI
from app.core.security import encrypt_secret
from app.devices.dependencies import HardeningConfigInspector
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider
from app.hardening.dependencies import resolve_device_audit_connection, resolve_partition_audit_target
from app.hardening.models import AuditFinding, AuditReport, ExecutionType, FindingStatus, HardeningProfile, HardeningRule, RuleScope
from app.hardening.repository import HardeningRepository
from app.hardening.service import HardeningService
from app.infrastructure.integrations.exceptions import IntegrationHTTPError
from app.users.models import User
from tests.support.factories.hardening_factory import HardeningFactory


class AsyncSavepoint:
    def __init__(self, transaction):
        self.transaction = transaction

    async def __aenter__(self):
        self.transaction.__enter__()
        return self

    async def __aexit__(self, *args):
        return self.transaction.__exit__(*args)


@pytest.fixture
def inventory_repository():
    @compiles(JSONB, "sqlite")
    def compile_jsonb(_type, _compiler, **_kwargs):
        return "JSON"

    engine = create_engine("sqlite://")

    @event.listens_for(engine, "connect")
    def configure_sqlite(connection, _record):
        connection.isolation_level = None
        connection.execute("PRAGMA foreign_keys=ON")

    @event.listens_for(engine, "begin")
    def begin_transaction(connection):
        connection.exec_driver_sql("BEGIN")

    Device.metadata.create_all(
        engine,
        tables=[Client.__table__, Device.__table__, DevicePartition.__table__, DeviceInterface.__table__],
    )
    session = Session(engine, expire_on_commit=False)
    db = MagicMock(spec=AsyncSession)
    db.scalar = AsyncMock(side_effect=session.scalar)
    db.scalars = AsyncMock(side_effect=session.scalars)
    db.execute = AsyncMock(side_effect=session.execute)
    db.refresh = AsyncMock(side_effect=session.refresh)
    db.commit = AsyncMock(side_effect=session.commit)
    db.rollback = AsyncMock(side_effect=session.rollback)
    db.flush = AsyncMock(side_effect=session.flush)
    db.delete = AsyncMock(side_effect=session.delete)
    db.add.side_effect = session.add
    db.begin_nested.side_effect = lambda: AsyncSavepoint(session.begin_nested())
    first = Device(name="FW-1", host="192.0.2.1")
    second = Device(name="FW-2", host="192.0.2.2")
    session.add_all([first, second])
    session.commit()
    try:
        yield DeviceRepository(db), session, first, second
    finally:
        session.close()
        engine.dispose()
        deregister(JSONB)


@pytest.mark.asyncio
async def test_sync_upserts_preserving_ids_creation_dates_and_device_isolation(inventory_repository):
    repo, session, first, second = inventory_repository
    initial = await repo.sync_interfaces(first.id, [
        DeviceInterfaceCreate(name="port1", type="physical"),
        DeviceInterfaceCreate(name="obsolete", type="physical"),
    ])
    original_id = initial[0].id
    created_at = initial[0].created_at
    await repo.sync_interfaces(second.id, [DeviceInterfaceCreate(name="port1", type="physical")])

    result = await repo.sync_interfaces(first.id, [
        DeviceInterfaceCreate(name="port1", type="aggregate", role="wan", is_management=True),
        DeviceInterfaceCreate(name="mgmt", type="physical", is_management=True),
    ])
    assert result[0].id == original_id
    assert result[0].created_at == created_at
    assert result[0].type is InterfaceType.AGGREGATE
    assert result[0].is_management is True
    assert result[0].last_synced_at is not None
    rows = session.scalars(select(DeviceInterface)).all()
    assert {(row.device_id, row.name) for row in rows} == {
        (first.id, "port1"), (first.id, "mgmt"), (second.id, "port1")
    }
    repo.db.commit.assert_not_awaited()
    lock_statement = repo.db.scalar.await_args.args[0]
    assert "FOR UPDATE" in str(lock_statement.compile(dialect=postgresql.dialect()))


@pytest.mark.asyncio
async def test_valid_empty_inventory_replaces_only_requested_device(inventory_repository):
    repo, session, first, second = inventory_repository
    for device in (first, second):
        await repo.sync_interfaces(device.id, [DeviceInterfaceCreate(name="port1", type="physical")])
    assert await repo.sync_interfaces(first.id, []) == []
    assert [(row.device_id, row.name) for row in session.scalars(select(DeviceInterface))] == [
        (second.id, "port1")
    ]


@pytest.mark.asyncio
async def test_sync_rejects_duplicate_names_before_writing(inventory_repository):
    repo, _, first, _ = inventory_repository
    interface = DeviceInterfaceCreate(name="port1", type="physical")
    with pytest.raises(ValueError, match="unique"):
        await repo.sync_interfaces(first.id, [interface, interface])
    repo.db.begin_nested.assert_not_called()


@pytest.mark.asyncio
async def test_interface_partition_must_belong_to_device(inventory_repository):
    repo, session, first, second = inventory_repository
    owned = DevicePartition(device_id=first.id, name="root")
    foreign = DevicePartition(device_id=second.id, name="root")
    session.add_all([owned, foreign])
    session.commit()
    await repo.sync_interfaces(first.id, [
        DeviceInterfaceCreate(name="port1", type="physical", partition_id=owned.id)
    ])
    with pytest.raises(ValueError, match="same device"):
        await repo.sync_interfaces(first.id, [
            DeviceInterfaceCreate(name="port1", type="physical", partition_id=foreign.id)
        ])
    interface = session.scalar(select(DeviceInterface).where(DeviceInterface.device_id == first.id))
    assert interface.partition_id == owned.id


@pytest.mark.asyncio
async def test_savepoint_rolls_back_partial_replace(inventory_repository):
    repo, session, first, _ = inventory_repository
    await repo.sync_interfaces(first.id, [
        DeviceInterfaceCreate(name="port1", type="physical"),
        DeviceInterfaceCreate(name="keep-on-failure", type="physical"),
    ])
    repo.db.flush.side_effect = RuntimeError("simulated flush failure")
    with pytest.raises(RuntimeError, match="simulated"):
        await repo.sync_interfaces(first.id, [
            DeviceInterfaceCreate(name="port1", type="aggregate"),
            DeviceInterfaceCreate(name="new", type="physical"),
        ])
    rows = session.scalars(select(DeviceInterface)).all()
    assert {row.name for row in rows} == {"port1", "keep-on-failure"}
    assert all(row.type is InterfaceType.PHYSICAL for row in rows)


@pytest.mark.asyncio
async def test_caller_can_roll_back_successful_sync(inventory_repository):
    repo, session, first, _ = inventory_repository
    await repo.sync_interfaces(first.id, [DeviceInterfaceCreate(name="port1", type="physical")])
    session.rollback()
    assert session.scalars(select(DeviceInterface)).all() == []


@pytest.mark.asyncio
async def test_sync_missing_device_is_explicit(inventory_repository):
    repo, _, _, _ = inventory_repository
    with pytest.raises(DeviceNotFoundError):
        await repo.sync_interfaces(uuid.uuid4(), [])


@pytest.mark.asyncio
async def test_live_audit_dtos_carry_persisted_device_snapshot(inventory_repository):
    repo, session, first, _ = inventory_repository
    first.encrypted_api_token = encrypt_secret("persisted-token")
    first.os_version = "7.4.2"
    first.hardware_model = "FortiGate 100F"
    first.has_disk = False
    first.api_capabilities = {"system/interface": {
        "endpoint": "cmdb/system/interface", "scope_context": "vdom", "params": {}
    }}
    partition = DevicePartition(device_id=first.id, name="root")
    session.add(partition)
    session.flush()
    await repo.sync_interfaces(first.id, [
        DeviceInterfaceCreate(
            name="dedicated-port", type="physical", is_management=True,
            partition_id=partition.id,
        ),
    ])
    session.commit()
    session.expire_all()
    api = DevicesAPI(repo.db)
    global_config = await resolve_device_audit_connection(first.id, api)
    partition_config, parent_id, name = await resolve_partition_audit_target(partition.id, api)
    for config in (global_config, partition_config):
        assert config.fortios_version == "7.4.2"
        assert config.hardware_model == "FortiGate 100F"
        assert config.has_disk is False
        assert config.api_capabilities == first.api_capabilities
        assert config.interfaces[0].name == "dedicated-port"
        assert config.interfaces[0].is_management is True
        assert config.interfaces[0].partition_id == partition.id
    assert parent_id == first.id
    assert name == "root"


@pytest.mark.asyncio
async def test_permission_justification_survives_report_persistence(inventory_repository):
    repo, session, first, _ = inventory_repository
    sqlite_metadata = MetaData()
    for model in (
        Client, Device, DevicePartition, DeviceInterface, User,
        HardeningProfile, HardeningRule, AuditReport, AuditFinding,
    ):
        model.__table__.to_metadata(sqlite_metadata)
    sqlite_metadata.tables["hardening_rules"].c.compatibility.server_default = None
    sqlite_metadata.tables["hardening_audit_findings"].c.defaulted_fields.server_default = None
    sqlite_metadata.create_all(session.get_bind())
    first.encrypted_api_token = encrypt_secret("persisted-token")
    first.os_version = "7.4.2"
    first.api_capabilities = {"system/global": {
        "endpoint": "cmdb/system/global", "scope_context": "chassis", "params": {}
    }}
    rule = HardeningFactory.build_rule(
        scope=RuleScope.GLOBAL, target_entity="system/global"
    )
    rule.profile = HardeningFactory.build_profile()
    session.add(rule)
    session.commit()
    fetcher = AsyncMock()
    fetcher.fetch_endpoints_data.side_effect = IntegrationHTTPError(403, "permission denied")
    config = await resolve_device_audit_connection(first.id, DevicesAPI(repo.db))
    service = HardeningService(HardeningRepository(repo.db), fetcher=fetcher)

    # Solo los snapshots de registro/actualizacion del dispositivo se persisten.
    report = await service.execute_full_device_audit(
        device_id=first.id, execution_type=ExecutionType.FULL_STANDARD,
        connection_config=config, partition_targets=[], standard="TEST", persist=True,
    )
    report_id = report["id"]
    session.expire_all()
    stored = session.get(AuditReport, report_id)
    assert stored.total_not_applicable == 1
    assert len(stored.findings) == 1
    finding = stored.findings[0]
    assert finding.status is FindingStatus.NOT_APPLICABLE
    assert "403" in finding.details["finding_translation"]
    assert "token no posee permisos de lectura" in finding.details["finding_translation"]
    assert "system/global" in finding.details["finding_translation"]


@pytest.mark.asyncio
async def test_service_rolls_back_metadata_and_interfaces_together(inventory_repository):
    repo, session, first, _ = inventory_repository
    first.serial_number = "SAME-SERIAL"
    first.encrypted_api_token = encrypt_secret("test-token")
    first.os_version = "7.4.2"
    first.api_capabilities = {"preserved": True}
    await repo.sync_interfaces(first.id, [
        DeviceInterfaceCreate(name="keep-on-failure", type="physical")
    ])
    session.commit()
    device_id = first.id
    repo.db.flush.side_effect = RuntimeError("interface flush failed")
    prober = AsyncMock()
    prober.probe.return_value = ConnectivityCheckResult(
        is_reachable=True, serial_number=first.serial_number,
        os_version="7.2.8", hardware_model="new-model",
    )
    fetcher = AsyncMock()
    fetcher.fetch_endpoints_data.return_value = {
        "system/interface": {"results": [{"name": "new", "type": "physical"}]}
    }
    service = DeviceService(
        repo.db, AsyncMock(), prober=prober, fetcher=fetcher,
        live_auditor=AsyncMock(audit_registered_device=AsyncMock(return_value=uuid.uuid4())),
    )

    with pytest.raises(RuntimeError, match="flush failed"):
        await service.sync_device(device_id)

    session.expire_all()
    stored = session.get(Device, device_id)
    assert stored.os_version == "7.4.2"
    assert stored.api_capabilities == {"preserved": True}
    assert stored.hardware_model is None
    assert [row.name for row in session.scalars(select(DeviceInterface))] == ["keep-on-failure"]
    repo.db.commit.assert_not_awaited()
    repo.db.rollback.assert_awaited_once()


@pytest.mark.asyncio
async def test_registration_persists_metadata_partition_and_inventory(inventory_repository):
    repo, session, _, _ = inventory_repository
    prober = AsyncMock()
    prober.probe.return_value = ConnectivityCheckResult(
        is_reachable=True, serial_number="NEW-REGISTRATION",
        os_version="v7.4.2", hardware_model="FortiGate 100F",
        has_disk=False, max_vdoms=10, vdom_mode="standalone",
    )
    fetcher = AsyncMock()
    fetcher.fetch_endpoints_data.return_value = {
        "system/interface": {"results": [
            {"name": "wan1", "type": "physical", "vdom": "root"},
            {"name": "mgmt", "type": "physical"},
            {"name": "vlan10", "type": "vlan"},
        ]}
    }
    service = DeviceService(
        repo.db, AsyncMock(), prober=prober, fetcher=fetcher,
        live_auditor=AsyncMock(audit_registered_device=AsyncMock(return_value=uuid.uuid4())),
    )

    device = await service.create_device(DeviceCreate(
        name="FW-REGISTERED", host="192.0.2.3", api_token="registration-test-token"
    ))

    session.expire_all()
    stored = session.get(Device, device.id)
    assert stored.os_version == "7.4.2"
    assert stored.has_disk is False
    assert stored.hardware_model == "FortiGate 100F"
    assert stored.api_capabilities["system/interface"]["endpoint"] == "cmdb/system/interface"
    assert {interface.name for interface in stored.interfaces} == {"wan1", "mgmt"}
    wan = next(interface for interface in stored.interfaces if interface.name == "wan1")
    assert wan.partition_id == stored.partitions[0].id
    repo.db.commit.assert_awaited_once()
    repo.db.rollback.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_interfaces", [False, True])
async def test_multi_vdom_registration_is_persisted_atomically(inventory_repository, fail_interfaces):
    repo, session, _, _ = inventory_repository
    prober = AsyncMock()
    prober.probe.return_value = ConnectivityCheckResult(
        is_reachable=True, serial_number="MULTI-VDOM-REGISTRATION",
        os_version="7.4.2", vdom_mode="multi-vdom",
    )
    fetcher = AsyncMock()
    fetcher.fetch_endpoints_data.side_effect = [
        {"cmdb/system/vdom": {"results": [{"name": "root"}, {"name": "SALES"}]}},
        {"system/interface": {"results": [
            {"name": "wan1", "type": "physical", "vdom": "SALES"},
            {"name": "mgmt", "type": "physical", "vdom": "root"},
        ]}},
    ]
    service = DeviceService(
        repo.db, AsyncMock(), prober=prober, fetcher=fetcher,
        live_auditor=AsyncMock(audit_registered_device=AsyncMock(return_value=uuid.uuid4())),
    )
    if fail_interfaces:
        service.repo.sync_interfaces = AsyncMock(side_effect=RuntimeError("inventory write failed"))
        with pytest.raises(RuntimeError, match="inventory write"):
            await service.create_device(DeviceCreate(
                name="FW-MULTI", host="192.0.2.3", api_token="registration-test-token"
            ))
        assert session.scalar(select(Device).where(Device.host == "192.0.2.3")) is None
        assert list(session.scalars(select(DevicePartition))) == []
        repo.db.commit.assert_not_awaited()
        repo.db.rollback.assert_awaited_once()
    else:
        device = await service.create_device(DeviceCreate(
            name="FW-MULTI", host="192.0.2.3", api_token="registration-test-token"
        ))
        device_id = device.id
        session.expire_all()
        stored = session.get(Device, device_id)
        partitions = {partition.name: partition.id for partition in stored.partitions}
        assert set(partitions) == {"root", "SALES"}
        assert {entry.name: entry.partition_id for entry in stored.interfaces} == {
            "wan1": partitions["SALES"], "mgmt": partitions["root"],
        }
        assert all(entry.last_synced_at is not None for entry in stored.interfaces)
        repo.db.commit.assert_awaited_once()
        repo.db.rollback.assert_not_awaited()


@pytest.mark.asyncio
async def test_offline_registration_and_refresh_follow_catalog_change_policy(inventory_repository):
    repo, session, _, _ = inventory_repository
    client = Client(name="Offline client")
    session.add(client)
    session.commit()
    provider = Mock(wraps=FortinetSyntaxProvider())
    fetcher = AsyncMock()
    service = DeviceService(
        repo.db, AsyncMock(), config_inspector=HardeningConfigInspector(),
        syntax_provider=provider, fetcher=fetcher,
    )
    content = (
        "#config-version=FGT60F-7.4.2-build2571:vdom=0\n"
        "config system global\n    set hostname offline-fw\nend\n"
    )
    device, _, _ = await service.register_device_from_config(
        content, client.id, serial_number="FGT60FTK22061709"
    )
    assert device.api_capabilities == FortinetSyntaxProvider().get_api_capabilities("7.4.2")
    provider.get_api_capabilities.reset_mock()

    await service.refresh_device_from_config(device.id, content)
    provider.get_api_capabilities.assert_not_called()
    await service.refresh_device_from_config(device.id, content.replace("7.4.2", "7.2.8"))
    provider.get_api_capabilities.assert_called_once_with("7.2.8", "fortigate")
    assert device.api_capabilities == FortinetSyntaxProvider().get_api_capabilities("7.2.8")
    fetcher.fetch_endpoints_data.assert_not_awaited()
