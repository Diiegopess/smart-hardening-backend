import uuid
from unittest.mock import AsyncMock, MagicMock, Mock

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.clients.api import ClientsAPI
from app.devices.exceptions import DeviceConnectionError, DeviceIdentityMismatchError
from app.devices.models import DevicePartition, DeviceType, PartitionKind, PlatformType
from app.devices.repository import DeviceRepository
from app.devices.schemas import (
    ConnectivityCheckResult,
    DeviceConnectionData,
    DeviceCreate,
    DeviceInterfaceCreate,
    DevicePartitionRead,
    DeviceUpdate,
)
from app.devices.service import DeviceService
from app.hardening.api import HardeningAPI
from app.hardening.models import ExecutionType
from app.infrastructure.integrations.base import BaseConfigFetcher
from app.infrastructure.integrations.exceptions import IntegrationHTTPError
from app.infrastructure.integrations.fortinet.prober import FortinetProber
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider
from tests.support.factories.device_factory import create_device_model

pytestmark = pytest.mark.asyncio


@pytest.fixture
def synchronization():
    db = MagicMock(spec=AsyncSession)
    prober = AsyncMock(spec=FortinetProber)
    fetcher = AsyncMock(spec=BaseConfigFetcher)
    provider = Mock(wraps=FortinetSyntaxProvider())
    device = create_device_model(
        os_version="7.4.2", api_capabilities={"preserved": {"endpoint": "previous"}}
    )
    partition = DevicePartition(id=uuid.uuid4(), device_id=device.id, name="root")
    prober.probe.return_value = ConnectivityCheckResult(
        is_reachable=True,
        serial_number=device.serial_number,
        os_version="v7.4.2",
        hardware_model="FortiGate-VM",
        platform_type=PlatformType.VIRTUAL,
        has_disk=False,
        max_vdoms=0,
        api_capabilities={"untrusted": True},
    )
    fetcher.fetch_endpoints_data.return_value = {
        "system/interface": {"results": [
            {"name": "wan1", "type": "physical", "role": "wan", "vdom": "root"},
            {"name": "mgmt", "type": "physical"},
            {"name": "vlan10", "type": "vlan"},
        ]}
    }
    service = DeviceService(
        db, AsyncMock(spec=ClientsAPI), prober=prober,
        fetcher=fetcher, syntax_provider=provider,
        live_auditor=AsyncMock(),
    )
    service.live_auditor.audit_registered_device.return_value = uuid.uuid4()
    service.repo = AsyncMock(spec=DeviceRepository)
    service.repo.get_by_id.return_value = device
    service.repo.get_by_host.return_value = None
    service.repo.get_by_serial_number.return_value = None
    service.repo.list_partitions.return_value = [partition]
    service.repo.update.side_effect = lambda value: value
    service.repo.create.side_effect = lambda value: value
    return service, device, partition


async def test_sync_preserves_catalog_object_when_version_is_unchanged(synchronization):
    service, device, partition = synchronization
    original = device.api_capabilities

    synced = await service.sync_device(device.id)

    assert synced.api_capabilities is original
    service.syntax_provider.get_api_capabilities.assert_not_called()
    assert synced.platform_type is PlatformType.VIRTUAL
    assert synced.hardware_model == "FortiGate-VM"
    assert synced.has_disk is False
    assert synced.max_vdoms == 0
    interfaces = service.repo.sync_interfaces.await_args.args[1]
    assert [interface.name for interface in interfaces] == ["wan1", "mgmt"]
    assert interfaces[0].partition_id == partition.id
    assert interfaces[1].is_management is True
    assert service.fetcher.fetch_endpoints_data.await_args.kwargs["endpoint_targets"] == {
        "system/interface": "*"
    }
    service.db.commit.assert_awaited_once()


@pytest.mark.parametrize("version,force", [("7.4.3", False), ("v7.4.2", True)])
async def test_catalog_refresh_is_conditional_and_uses_device_type(synchronization, version, force):
    service, device, _ = synchronization
    service.prober.probe.return_value.os_version = version

    await service.sync_device(device.id, force_capabilities_refresh=force)

    service.syntax_provider.get_api_capabilities.assert_called_once_with(
        version.lstrip("v"), DeviceType.FORTIGATE.value
    )
    assert device.api_capabilities == FortinetSyntaxProvider().get_api_capabilities(version)
    assert "untrusted" not in device.api_capabilities


async def test_version_normalization_does_not_trigger_false_refresh(synchronization):
    service, device, _ = synchronization
    service.prober.probe.return_value.os_version = "v7.4.2,build2571"
    await service.sync_device(device.id)
    service.syntax_provider.get_api_capabilities.assert_not_called()


async def test_missing_catalog_is_not_refilled_implicitly_on_same_version(synchronization):
    service, device, _ = synchronization
    device.api_capabilities = None
    await service.sync_device(device.id)
    assert device.api_capabilities is None
    service.syntax_provider.get_api_capabilities.assert_not_called()


async def test_other_device_types_do_not_use_fortigate_catalog_or_endpoints(synchronization):
    service, device, _ = synchronization
    device.device_type = DeviceType.FORTIANALYZER
    with pytest.raises(DeviceConnectionError, match="FortiGate"):
        await service.sync_device(device.id, force_capabilities_refresh=True)
    service.syntax_provider.get_api_capabilities.assert_not_called()
    service.prober.probe.assert_not_awaited()
    service.fetcher.fetch_endpoints_data.assert_not_awaited()


async def test_unknown_status_fields_do_not_erase_observed_hardware(synchronization):
    service, device, _ = synchronization
    device.has_disk = True
    device.hardware_model = "FortiGate 100F"
    service.prober.probe.return_value = ConnectivityCheckResult(
        is_reachable=True, serial_number=device.serial_number
    )
    await service.sync_device(device.id)
    assert device.has_disk is True
    assert device.hardware_model == "FortiGate 100F"
    assert device.os_version == "7.4.2"
    service.syntax_provider.get_api_capabilities.assert_not_called()


@pytest.mark.parametrize(
    "payload",
    [None, {}, {"results": None}, {"results": [None]}, {"results": [{"name": "broken"}]},
     {"status": "error", "results": []}, {"http_status": 403, "results": []},
     {"limit_reached": True, "results": []}],
)
async def test_malformed_or_failed_inventory_never_deletes_interfaces(synchronization, payload):
    service, device, _ = synchronization
    service.fetcher.fetch_endpoints_data.return_value = {"system/interface": payload}
    with pytest.raises(DeviceConnectionError):
        await service.sync_device(device.id)
    service.repo.sync_interfaces.assert_not_awaited()
    service.db.commit.assert_not_awaited()
    service.db.rollback.assert_awaited_once()


async def test_inventory_http_failure_is_explicit_and_rolls_back(synchronization):
    service, device, _ = synchronization
    service.fetcher.fetch_endpoints_data.side_effect = IntegrationHTTPError(403, "denied")
    with pytest.raises(DeviceConnectionError):
        await service.sync_device(device.id)
    service.repo.sync_interfaces.assert_not_awaited()
    service.db.commit.assert_not_awaited()
    service.db.rollback.assert_awaited_once()


@pytest.mark.parametrize("results", [[], [{"name": "vlan10", "type": "vlan"}]])
async def test_valid_empty_inventory_can_replace_existing_interfaces(synchronization, results):
    service, device, _ = synchronization
    service.fetcher.fetch_endpoints_data.return_value = {"system/interface": {"results": results}}
    await service.sync_device(device.id)
    service.repo.sync_interfaces.assert_awaited_once_with(device.id, [])


async def test_multi_vdom_responses_are_collected_and_owned(synchronization):
    service, device, partition = synchronization
    other = DevicePartition(id=uuid.uuid4(), device_id=device.id, name="SALES")
    service.repo.list_partitions.return_value = [partition, other]
    service.fetcher.fetch_endpoints_data.return_value = {"system/interface": [
        {"vdom": "root", "results": [{"name": "wan1", "type": "physical"}]},
        {"vdom": "SALES", "results": [{"name": "lan1", "type": "hard-switch"}]},
    ]}
    await service.sync_device(device.id)
    interfaces = service.repo.sync_interfaces.await_args.args[1]
    assert [(interface.name, interface.partition_id) for interface in interfaces] == [
        ("wan1", partition.id), ("lan1", other.id)
    ]


async def test_conflicting_names_across_vdoms_do_not_replace_inventory(synchronization):
    service, device, _ = synchronization
    service.fetcher.fetch_endpoints_data.return_value = {"system/interface": [
        {"vdom": "root", "results": [{"name": "port1", "type": "physical"}]},
        {"vdom": "OTHER", "results": [{"name": "port1", "type": "physical"}]},
    ]}
    with pytest.raises(DeviceConnectionError, match="duplicadas"):
        await service.sync_device(device.id)
    service.repo.sync_interfaces.assert_not_awaited()


async def test_identity_change_prevents_metadata_and_interface_writes(synchronization):
    service, device, _ = synchronization
    original = device.api_capabilities
    service.prober.probe.return_value.serial_number = "DIFFERENT-SERIAL"
    with pytest.raises(DeviceIdentityMismatchError):
        await service.sync_device(device.id, force_capabilities_refresh=True)
    assert device.api_capabilities is original
    service.fetcher.fetch_endpoints_data.assert_not_awaited()
    service.db.commit.assert_not_awaited()


@pytest.mark.parametrize("change", ["host", "port", "api_token"])
async def test_connection_updates_sync_without_replacing_unchanged_capabilities(synchronization, change):
    service, device, _ = synchronization
    original = device.api_capabilities
    values = {"host": "192.0.2.90", "port": 8443, "api_token": "new-connection-token"}
    updated = await service.update_device(device.id, DeviceUpdate(**{change: values[change]}))
    assert updated.api_capabilities is original
    service.syntax_provider.get_api_capabilities.assert_not_called()
    service.repo.sync_interfaces.assert_awaited_once()
    if change == "api_token":
        assert service.fetcher.fetch_endpoints_data.await_args.kwargs["api_token"] == values[change]


async def test_name_only_update_does_not_require_network(synchronization):
    service, device, _ = synchronization
    await service.update_device(device.id, DeviceUpdate(name="Renamed firewall"))
    service.prober.probe.assert_not_awaited()
    service.fetcher.fetch_endpoints_data.assert_not_awaited()
    service.syntax_provider.get_api_capabilities.assert_not_called()


async def test_explicit_version_change_updates_catalog_without_network(synchronization):
    service, device, _ = synchronization
    await service.update_device(device.id, DeviceUpdate(fortios_version="v7.2.8"))
    assert device.os_version == "7.2.8"
    service.syntax_provider.get_api_capabilities.assert_called_once_with("7.2.8", "fortigate")
    service.prober.probe.assert_not_awaited()


async def test_registration_resolves_catalog_and_rolls_back_if_inventory_persistence_fails(synchronization):
    service, _, _ = synchronization
    service.repo.list_partitions.return_value = [
        DevicePartition(id=uuid.uuid4(), name=PartitionKind.DEFAULT.value)
    ]
    service.repo.sync_interfaces.side_effect = RuntimeError("persistence failure")
    with pytest.raises(RuntimeError, match="persistence"):
        await service.create_device(DeviceCreate(
            name="FW-NEW", host="192.0.2.100", api_token="registration-test-token"
        ))
    candidate = service.repo.create.await_args.args[0]
    assert candidate.api_capabilities == FortinetSyntaxProvider().get_api_capabilities("7.4.2")
    assert candidate.platform_type is PlatformType.VIRTUAL
    service.db.commit.assert_not_awaited()
    service.db.rollback.assert_awaited_once()


async def test_connectivity_test_remains_read_only(synchronization):
    service, device, _ = synchronization
    result = await service.test_existing_device_connectivity(device.id)
    assert result.platform_type is PlatformType.VIRTUAL
    service.repo.sync_interfaces.assert_not_awaited()
    service.db.commit.assert_not_awaited()
    service.syntax_provider.get_api_capabilities.assert_not_called()


async def test_connectivity_discovers_vdoms_and_normalized_interfaces_without_persisting(synchronization):
    service, _, _ = synchronization
    service.prober.probe.return_value.vdom_mode = "multi-vdom"
    service.fetcher.fetch_endpoints_data.side_effect = [
        {"cmdb/system/vdom": {"results": [{"name": "root"}, {"name": "SALES"}]}},
        {"system/interface": [
            {"vdom": "root", "results": [{"name": "mgmt", "type": "physical"}]},
            {"vdom": "SALES", "results": [
                {"name": "wan1", "type": "physical", "role": "wan"},
                {"name": "vlan10", "type": "vlan"},
            ]},
        ]},
    ]

    result = await service.test_connectivity("192.0.2.1", 443, "test-token")

    assert result.is_reachable
    assert result.vdoms == ["root", "SALES"]
    assert [(entry.name, entry.vdom) for entry in result.interfaces] == [
        ("mgmt", "root"), ("wan1", "SALES")
    ]
    assert result.interfaces[0].is_management
    calls = service.fetcher.fetch_endpoints_data.await_args_list
    assert calls[0].kwargs["endpoint_targets"] == {"cmdb/system/vdom": None}
    assert calls[1].kwargs["endpoint_targets"] == {"system/interface": "*"}
    service.repo.sync_partitions.assert_not_awaited()
    service.repo.sync_interfaces.assert_not_awaited()
    service.db.commit.assert_not_awaited()


@pytest.mark.parametrize("failure", [
    IntegrationHTTPError(403, "denied"),
    {"cmdb/system/vdom": {"results": []}},
    {"cmdb/system/vdom": {"limit_reached": True, "results": [{"name": "root"}]}},
    {"cmdb/system/vdom": {"results": [{"name": None}]}},
])
async def test_vdom_discovery_failures_prevent_successful_test_and_registration(synchronization, failure):
    service, _, _ = synchronization
    service.prober.probe.return_value.vdom_mode = "multi-vdom"
    if isinstance(failure, Exception):
        service.fetcher.fetch_endpoints_data.side_effect = failure
    else:
        service.fetcher.fetch_endpoints_data.return_value = failure
    result = await service.test_connectivity("192.0.2.1", 443, "test-token")
    assert not result.is_reachable
    assert result.error_message
    assert result.interfaces == []
    with pytest.raises(DeviceConnectionError):
        await service.create_device(DeviceCreate(
            name="FW-NEW", host="192.0.2.100", api_token="registration-test-token"
        ))
    service.repo.create.assert_not_awaited()
    service.db.commit.assert_not_awaited()


async def test_registration_persists_all_vdoms_before_interfaces_commit_and_created_event(synchronization):
    from app.core.events.base import EventMetadata

    service, _, partition = synchronization
    service.prober.probe.return_value.vdom_mode = "multi-vdom"
    sales = DevicePartition(id=uuid.uuid4(), name="SALES")
    service.fetcher.fetch_endpoints_data.side_effect = [
        {"cmdb/system/vdom": {"results": [{"name": "root"}, {"name": "SALES"}]}},
        {"system/interface": {"results": [
            {"name": "wan1", "type": "physical", "vdom": "SALES"},
        ]}},
    ]
    order = []

    async def persist_partitions(*args, **kwargs):
        order.append("partitions")
        service.repo.list_partitions.return_value = [partition, sales]

    async def persist_interfaces(device_id, interfaces):
        order.append("interfaces")
        assert interfaces[0].partition_id == sales.id

    service.repo.sync_partitions.side_effect = persist_partitions
    service.repo.sync_interfaces.side_effect = persist_interfaces
    async def audit_device(device_id, executed_by=None):
        order.append("audit")
        assert device_id == service.repo.create.await_args.args[0].id
        assert executed_by is not None
        return uuid.uuid4()

    service.live_auditor.audit_registered_device.side_effect = audit_device
    service.db.commit.side_effect = lambda: order.append("commit")
    service.publisher = AsyncMock()
    service.publisher.publish.side_effect = lambda **kwargs: order.append("event")
    await service.create_device(
        DeviceCreate(name="FW-NEW", host="192.0.2.100", api_token="registration-test-token"),
        metadata=EventMetadata(actor_id=str(uuid.uuid4())),
        executed_by=uuid.uuid4(),
    )
    assert order == ["partitions", "interfaces", "audit", "commit", "event"]
    service.repo.sync_partitions.assert_awaited_once_with(
        service.repo.create.await_args.args[0].id,
        [("root", PartitionKind.VDOM, True), ("SALES", PartitionKind.VDOM, False)],
        commit=False,
    )
    assert service.fetcher.fetch_endpoints_data.await_count == 2


async def test_initial_live_audit_failure_rolls_back_registration(synchronization):
    service, _, _ = synchronization
    service.repo.list_partitions.return_value = [
        DevicePartition(id=uuid.uuid4(), name=PartitionKind.DEFAULT.value)
    ]
    service.live_auditor.audit_registered_device.side_effect = RuntimeError("audit failed")

    with pytest.raises(RuntimeError, match="audit failed"):
        await service.create_device(DeviceCreate(
            name="FW-NEW", host="192.0.2.100", api_token="registration-test-token"
        ))

    service.db.commit.assert_not_awaited()
    service.db.rollback.assert_awaited_once()


async def test_registration_is_rejected_if_initial_auditor_is_not_configured(synchronization):
    service, _, _ = synchronization
    service.live_auditor = None

    with pytest.raises(DeviceConnectionError, match="auditoría inicial"):
        await service.create_device(DeviceCreate(
            name="FW-NEW", host="192.0.2.100", api_token="registration-test-token"
        ))

    service.repo.get_by_host.assert_not_awaited()
    service.repo.create.assert_not_awaited()
    service.db.commit.assert_not_awaited()


async def test_live_audit_adapter_builds_full_audit_from_persisted_device(monkeypatch):
    device_id = uuid.uuid4()
    root_id = uuid.uuid4()
    sales_id = uuid.uuid4()
    connection = DeviceConnectionData(
        device_id=device_id,
        host="192.0.2.1",
        port=443,
        decrypted_token="secret-token",
        fortios_version="7.4.2",
        serial_number="FGT123456789",
        has_vdom_enabled=True,
        has_disk=True,
        max_vdoms=10,
        has_dedicated_mgmt=True,
        hardware_model="FG-100F",
        api_capabilities={"system/interface": {"endpoint": "cmdb/system/interface"}},
        interfaces=[DeviceInterfaceCreate(
            name="mgmt", type="physical", is_management=True
        )],
    )
    partitions = [
        DevicePartitionRead(
            id=root_id, device_id=device_id, name="root", kind="vdom",
            is_root=True, is_active=True, created_at="2026-01-01T00:00:00Z",
            updated_at="2026-01-01T00:00:00Z",
        ),
        DevicePartitionRead(
            id=sales_id, device_id=device_id, name="SALES", kind="vdom",
            is_root=False, is_active=True, created_at="2026-01-01T00:00:00Z",
            updated_at="2026-01-01T00:00:00Z",
        ),
    ]
    devices_api = AsyncMock()
    devices_api.get_connection_data.return_value = connection
    devices_api.get_device_partitions.return_value = partitions
    monkeypatch.setattr("app.hardening.api.DevicesAPI", lambda _session: devices_api)
    hardening_service = AsyncMock()
    report_id = uuid.uuid4()
    hardening_service.execute_system_profiles_live_audit.return_value = [
        {"report_id": uuid.uuid4()}, {"report_id": report_id},
    ]
    api = HardeningAPI(session=MagicMock(), service=hardening_service)
    actor_id = uuid.uuid4()

    result = await api.audit_registered_device(device_id, executed_by=actor_id)

    assert result == report_id
    devices_api.get_connection_data.assert_awaited_once_with(
        device_id, allow_inactive=True
    )
    devices_api.get_device_partitions.assert_awaited_once_with(
        device_id, active_only=True, kind=PartitionKind.VDOM
    )
    call = hardening_service.execute_system_profiles_live_audit.await_args.kwargs
    assert call["device_id"] == device_id
    assert call["partition_targets"] == [(root_id, "root"), (sales_id, "SALES")]
    assert call["executed_by"] == actor_id
    assert call["connection_config"].interfaces[0].name == "mgmt"


async def test_standalone_registration_links_interfaces_to_default_root_partition(synchronization):
    service, _, _ = synchronization
    service.prober.probe.return_value.vdom_mode = "standalone"
    default = DevicePartition(id=uuid.uuid4(), name=PartitionKind.DEFAULT.value)
    service.repo.list_partitions.return_value = [default]
    order = []
    service.repo.sync_interfaces.side_effect = lambda *args: order.append("interfaces")
    service.db.commit.side_effect = lambda: order.append("commit")

    await service.create_device(
        DeviceCreate(name="FW-NEW", host="192.0.2.100", api_token="registration-test-token")
    )

    root = service.db.add.call_args.args[0]
    assert (root.name, root.kind, root.is_root) == ("default", PartitionKind.DEFAULT, True)
    interfaces = service.repo.sync_interfaces.await_args.args[1]
    assert [entry.name for entry in interfaces] == ["wan1", "mgmt"]
    assert all(entry.partition_id == default.id for entry in interfaces)
    service.repo.sync_partitions.assert_not_awaited()
    assert order == ["interfaces", "commit"]


async def test_standalone_discovery_omits_vdom_endpoint_and_uses_root(synchronization):
    service, _, _ = synchronization
    service.prober.probe.return_value.vdom_mode = "standalone"
    result = await service.test_connectivity("192.0.2.1", 443, "test-token")
    assert result.is_reachable
    assert result.vdoms == ["root"]
    assert all(entry.vdom == "root" for entry in result.interfaces)
    service.fetcher.fetch_endpoints_data.assert_awaited_once()
    assert service.fetcher.fetch_endpoints_data.await_args.kwargs["endpoint_targets"] == {
        "system/interface": None
    }
