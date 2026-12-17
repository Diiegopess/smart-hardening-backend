import uuid
from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.core.exceptions import AppException
from app.core.rbac.context import AuthenticatedUser
from app.core.security import decrypt_secret
from app.devices.api import DevicesAPI
from app.devices.exceptions import (
    DeviceAlreadyExistsError,
    DeviceConnectionError,
    InvalidDeviceConfigFileError,
    OfflineDeviceOperationError,
)
from app.devices.dependencies import (
    HardeningConfigInspector,
    get_device_fetcher,
    get_device_prober,
    get_live_device_auditor,
)
from app.devices.models import (
    Device,
    DeviceInterface,
    DevicePartition,
    DeviceRegistrationSource,
    PartitionKind,
)
from app.devices.schemas import ConnectivityCheckResult, DeviceCreate
from app.devices.service import DeviceService
from app.clients.api import ClientsAPI
from app.infrastructure.brokers.factory import get_event_publisher
from app.main import app
from tests.support.factories.client_factory import ClientFactory
from tests.support.factories.user_factory import UserFactory
from tests.hardening.services.test_backup_audit_service import _isolate_system_profiles


class StaticProber:
    def __init__(self, result: ConnectivityCheckResult) -> None:
        self.result = result
        self.calls: list[dict[str, object]] = []

    async def probe(self, host: str, port: int, api_token: str):
        self.calls.append(
            {"host": host, "port": port, "api_token": api_token}
        )
        return self.result


@pytest.mark.integration
@pytest.mark.anyio
async def test_device_registration_requires_successful_probe_and_encrypts_token(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    user_id = uuid.uuid4()
    previous_user = app.dependency_overrides.get(get_current_user)
    previous_publisher = app.dependency_overrides.get(get_event_publisher)
    previous_live_auditor = app.dependency_overrides.get(get_live_device_auditor)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=user_id,
        email="device-admin@example.com",
        is_superuser=True,
        permissions={"devices:create"},
    )
    app.dependency_overrides[get_event_publisher] = lambda: AsyncMock()
    live_auditor = AsyncMock(
        audit_registered_device=AsyncMock(return_value=uuid.uuid4())
    )
    app.dependency_overrides[get_live_device_auditor] = lambda: live_auditor
    app.dependency_overrides[get_device_fetcher] = lambda: AsyncMock(
        fetch_endpoints_data=AsyncMock(return_value={
            "system/interface": {"results": []},
            "cmdb/system/vdom": {"results": [{"name": "root"}]},
        })
    )

    payload = {
        "name": "Registered smoke firewall",
        "host": "192.0.2.101",
        "port": 443,
        "api_token": "registration-secret-token",
        "fortios_version": "7.2",
        "has_vdom_enabled": True,
    }
    unavailable_prober = StaticProber(
        ConnectivityCheckResult(
            is_reachable=False,
            error_message="Connection refused",
        )
    )
    app.dependency_overrides[get_device_prober] = lambda: unavailable_prober

    try:
        rejected = await async_client.post("/api/v1/devices", json=payload)
        missing = await db_session.scalar(
            select(Device).where(Device.host == payload["host"])
        )

        successful_prober = StaticProber(
            ConnectivityCheckResult(
                is_reachable=True,
                serial_number="FGT-REGISTRATION-001",
                detected_version="v7.2.8",
                vdom_mode="multi-vdom",
            )
        )
        app.dependency_overrides[get_device_prober] = lambda: successful_prober
        payload["host"] = "192.0.2.102"
        created = await async_client.post("/api/v1/devices", json=payload)
    finally:
        app.dependency_overrides.pop(get_device_prober, None)
        app.dependency_overrides.pop(get_device_fetcher, None)
        if previous_live_auditor is None:
            app.dependency_overrides.pop(get_live_device_auditor, None)
        else:
            app.dependency_overrides[get_live_device_auditor] = previous_live_auditor
        if previous_user is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous_user
        if previous_publisher is None:
            app.dependency_overrides.pop(get_event_publisher, None)
        else:
            app.dependency_overrides[get_event_publisher] = previous_publisher

    assert rejected.status_code == 502
    assert missing is None
    assert unavailable_prober.calls == [
        {
            "host": "192.0.2.101",
            "port": 443,
            "api_token": "registration-secret-token",
        }
    ]
    assert created.status_code == 201, created.text
    saved = await db_session.get(Device, created.json()["id"])
    assert saved is not None
    assert saved.encrypted_api_token != payload["api_token"]
    assert saved.encrypted_api_token.startswith("aes256gcm:")
    assert decrypt_secret(saved.encrypted_api_token) == payload["api_token"]
    assert successful_prober.calls == [
        {
            "host": "192.0.2.102",
            "port": 443,
            "api_token": "registration-secret-token",
        }
    ]


@pytest.mark.integration
@pytest.mark.anyio
async def test_service_does_not_persist_when_probe_raises(db_session: AsyncSession):
    prober = AsyncMock()
    prober.probe.side_effect = OSError("unreachable")
    service = DeviceService(
        db=db_session,
        clients_api=ClientsAPI(db_session),
        prober=prober,
    )
    payload = DeviceCreate(
        name="No probe firewall",
        host="192.0.2.103",
        api_token="long-enough-secret",
    )

    with pytest.raises(DeviceConnectionError):
        await service.create_device(payload)

    assert await db_session.scalar(
        select(Device).where(Device.host == payload.host)
    ) is None


OFFLINE_MULTI_VDOM_CONF = """#config-version=FGT60F-7.2.8-FW-build1639-240129:opmode=0:vdom=1:user=admin
config global
    config system global
        set alias "FGT60FTK2209A001"
        set hostname "offline-branch-fw"
    end
    config system interface
        edit "root-port"
            set vdom "root"
            set allowaccess ssh
        next
        edit "legal-port"
            set vdom "LEGALES"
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
    edit "LEGALES"
        config firewall policy
            edit 2
                set action deny
            next
        end
    next
end
"""

OFFLINE_STANDALONE_CONF = """#config-version=FGT40F-7.4.3-FW-build2573-240201:opmode=0:vdom=0:user=admin
config system global
    set hostname "standalone-offline"
end
"""


def _config_service(db_session: AsyncSession, publisher=None) -> DeviceService:
    return DeviceService(
        db=db_session,
        clients_api=ClientsAPI(db_session),
        prober=AsyncMock(),
        publisher=publisher,
        config_inspector=HardeningConfigInspector(),
    )


@pytest.mark.integration
@pytest.mark.anyio
async def test_register_device_from_config_assigns_client_to_every_detected_partition(
    db_session: AsyncSession,
):
    client = await ClientFactory.create(db_session, name="Offline VDOM client")
    service = _config_service(db_session)

    device, config_meta, _ = await service.register_device_from_config(
        file_content=OFFLINE_MULTI_VDOM_CONF, client_id=client.id
    )

    saved = await db_session.get(Device, device.id)
    partitions = (
        await db_session.scalars(
            select(DevicePartition).where(DevicePartition.device_id == device.id)
        )
    ).all()
    assert saved is not None
    assert saved.name == "offline-branch-fw"
    assert saved.host is None and saved.port is None
    assert saved.encrypted_api_token is None
    assert saved.registration_source is DeviceRegistrationSource.CONFIG_FILE
    assert saved.os_version == "7.2.8"
    assert saved.has_partitions_enabled is True
    assert config_meta.model == "FGT60F"
    assert sorted(p.name for p in partitions) == ["LEGALES", "root"]
    assert {p.client_id for p in partitions} == {client.id}
    assert {p.kind for p in partitions} == {PartitionKind.VDOM}
    assert [p.name for p in partitions if p.is_root] == ["root"]
    assert await DevicesAPI(db_session).get_device_owner_client_id(device.id) == client.id


@pytest.mark.integration
@pytest.mark.anyio
@pytest.mark.parametrize("standalone", [False, True])
async def test_config_registration_persists_inventory_with_partition_ownership(db_session, standalone):
    client = await ClientFactory.create(db_session)
    if standalone:
        content = OFFLINE_STANDALONE_CONF + '''
config system interface
    edit "port3"
        set type physical
        set role undefined
        set status down
    next
    edit "vlan10"
        set type vlan
    next
end
'''
    else:
        content = OFFLINE_MULTI_VDOM_CONF.replace(
            'set allowaccess', 'set type physical\n            set allowaccess'
        )
    service = _config_service(db_session)
    device, _, _ = await service.register_device_from_config(
        file_content=content, client_id=client.id,
        serial_number="FGT40FTK2300B002" if standalone else None,
    )
    rows = (await db_session.execute(
        select(DeviceInterface.name, DevicePartition.name)
        .join(DevicePartition, DeviceInterface.partition_id == DevicePartition.id)
        .where(DeviceInterface.device_id == device.id)
    )).all()
    assert set(rows) == (
        {("port3", "default")} if standalone
        else {("root-port", "root"), ("legal-port", "LEGALES")}
    )
    service.prober.probe.assert_not_called()


@pytest.mark.integration
@pytest.mark.anyio
async def test_register_standalone_config_creates_single_default_partition(
    db_session: AsyncSession,
):
    client = await ClientFactory.create(db_session)
    device, _, _ = await _config_service(db_session).register_device_from_config(
        file_content=OFFLINE_STANDALONE_CONF,
        client_id=client.id,
        name="Sucursal Norte",
        serial_number="fgt40ftk2300b002",
    )

    partitions = (
        await db_session.scalars(
            select(DevicePartition).where(DevicePartition.device_id == device.id)
        )
    ).all()
    assert device.name == "Sucursal Norte"
    assert device.serial_number == "FGT40FTK2300B002"
    assert device.os_version == "7.4.3"
    assert device.has_partitions_enabled is False
    assert [(p.name, p.kind, p.is_root, p.client_id) for p in partitions] == [
        ("default", PartitionKind.DEFAULT, True, client.id)
    ]


@pytest.mark.integration
@pytest.mark.anyio
async def test_register_device_from_config_rejects_invalid_file_and_inactive_client(
    db_session: AsyncSession,
):
    active_client = await ClientFactory.create(db_session)
    inactive_client = await ClientFactory.create(db_session, is_active=False)
    service = _config_service(db_session)
    count_before = await db_session.scalar(select(func.count(Device.id)))

    with pytest.raises(InvalidDeviceConfigFileError):
        await service.register_device_from_config(
            file_content="config system global\nend\n", client_id=active_client.id
        )
    with pytest.raises(AppException):
        await service.register_device_from_config(
            file_content=OFFLINE_STANDALONE_CONF,
            client_id=inactive_client.id,
            serial_number="FGT40FTK2300B003",
        )

    assert await db_session.scalar(select(func.count(Device.id))) == count_before


@pytest.mark.integration
@pytest.mark.anyio
async def test_offline_device_blocks_live_operations(db_session: AsyncSession):
    client = await ClientFactory.create(db_session)
    service = _config_service(db_session)
    device, _, _ = await service.register_device_from_config(
        file_content=OFFLINE_MULTI_VDOM_CONF, client_id=client.id
    )
    devices_api = DevicesAPI(db_session)

    with pytest.raises(OfflineDeviceOperationError):
        await service.test_existing_device_connectivity(device.id)
    with pytest.raises(OfflineDeviceOperationError):
        await service.sync_device_partitions(device.id, kind=PartitionKind.VDOM)
    assert await devices_api.get_connection_data(device.id) is None
    assert await devices_api.is_config_file_device(device.id) is True
    target = await devices_api.get_backup_audit_target(device.id)
    assert target is not None
    assert sorted(name for _, name in target.partitions) == ["LEGALES", "root"]
    service.prober.probe.assert_not_called()


@pytest.mark.integration
@pytest.mark.anyio
async def test_register_from_config_endpoint_creates_offline_device(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    client = await ClientFactory.create(db_session, name="Offline endpoint client")
    profiles, _ = await _isolate_system_profiles(db_session)
    user = await UserFactory.create_user(db_session, with_credentials=False)
    publisher = AsyncMock()
    previous_user = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=user.id,
        email="offline-admin@example.com",
        is_superuser=True,
        permissions={"devices:create"},
    )
    app.dependency_overrides[get_event_publisher] = lambda: publisher
    content = OFFLINE_MULTI_VDOM_CONF.replace(
        "set allowaccess", "set type physical\n            set allowaccess"
    )
    try:
        created = await async_client.post(
            "/api/v1/devices/from-config",
            data={"client_id": str(client.id)},
            files={"file": ("backup.conf", content, "text/plain")},
        )
        invalid = await async_client.post(
            "/api/v1/devices/from-config",
            data={"client_id": str(client.id)},
            files={"file": ("notes.txt", "hola mundo", "text/plain")},
        )
    finally:
        app.dependency_overrides.pop(get_event_publisher, None)
        if previous_user is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous_user

    assert created.status_code == 201, created.text
    body = created.json()
    assert body["host"] is None and body["port"] is None
    assert body["registration_source"] == "config_file"
    assert body["fortios_version"] == "7.2.8"
    assert body["detected_model"] == "FGT60F"
    assert body["serial_number"] == "FGT60FTK2209A001"
    assert sorted(body["detected_partitions"]) == ["LEGALES", "root"]
    assert {audit["profile_id"] for audit in body["initial_audits"]} == {
        str(profile.id) for profile in profiles
    }
    assert {p["client_id"] for p in body["partitions"]} == {str(client.id)}
    assert {interface["name"] for interface in body["interfaces"]} == {"root-port", "legal-port"}
    assert all(interface["partition_id"] for interface in body["interfaces"])
    assert invalid.status_code == 422
    publisher.publish.assert_awaited_once()
    event = publisher.publish.await_args.kwargs["event"]
    assert event.event_type == "device.created"
    assert event.payload["registration_source"] == "config_file"
    assert event.payload["serial_number"] == "FGT60FTK2209A001"


@pytest.mark.integration
@pytest.mark.anyio
async def test_register_from_config_requires_serial_when_file_has_none(
    db_session: AsyncSession,
):
    client = await ClientFactory.create(db_session)
    service = _config_service(db_session)
    count_before = await db_session.scalar(select(func.count(Device.id)))

    with pytest.raises(InvalidDeviceConfigFileError, match="número de serie"):
        await service.register_device_from_config(
            file_content=OFFLINE_STANDALONE_CONF, client_id=client.id
        )
    with pytest.raises(InvalidDeviceConfigFileError, match="no es un número de serie"):
        await service.register_device_from_config(
            file_content=OFFLINE_STANDALONE_CONF, client_id=client.id, serial_number="ABC"
        )

    assert await db_session.scalar(select(func.count(Device.id))) == count_before


@pytest.mark.integration
@pytest.mark.anyio
async def test_register_from_config_detects_serial_from_filename(db_session: AsyncSession):
    client = await ClientFactory.create(db_session)
    device, config_meta, _ = await _config_service(db_session).register_device_from_config(
        file_content=OFFLINE_STANDALONE_CONF,
        client_id=client.id,
        filename="FGT40FTK2300C004_20260115_1030.conf",
    )

    assert device.serial_number == "FGT40FTK2300C004"
    assert config_meta.serial_number == "FGT40FTK2300C004"


@pytest.mark.integration
@pytest.mark.anyio
async def test_register_from_config_rejects_manual_serial_conflicting_with_file(
    db_session: AsyncSession,
):
    client = await ClientFactory.create(db_session)

    with pytest.raises(InvalidDeviceConfigFileError, match="FGT60FTK2209A001"):
        await _config_service(db_session).register_device_from_config(
            file_content=OFFLINE_MULTI_VDOM_CONF,
            client_id=client.id,
            serial_number="FGT60FTK9999Z999",
        )


@pytest.mark.integration
@pytest.mark.anyio
async def test_register_from_config_serial_is_the_only_duplicate_control(
    db_session: AsyncSession,
):
    client_a = await ClientFactory.create(db_session)
    client_b = await ClientFactory.create(db_session)
    service = _config_service(db_session)

    first, _, _ = await service.register_device_from_config(
        file_content=OFFLINE_MULTI_VDOM_CONF, client_id=client_a.id
    )
    # Mismo serial: bloqueado aunque cambie el nombre o el cliente.
    for client_id, name in ((client_a.id, "Otro nombre"), (client_b.id, None)):
        with pytest.raises(DeviceAlreadyExistsError, match="FGT60FTK2209A001"):
            await service.register_device_from_config(
                file_content=OFFLINE_MULTI_VDOM_CONF, client_id=client_id, name=name
            )
    # Mismo hostname/nombre pero serial distinto: es otro equipo y se permite.
    other_unit = OFFLINE_MULTI_VDOM_CONF.replace("FGT60FTK2209A001", "FGT60FTK2209A099")
    second, _, _ = await service.register_device_from_config(
        file_content=other_unit, client_id=client_a.id
    )

    assert first.name == second.name == "offline-branch-fw"
    assert {first.serial_number, second.serial_number} == {
        "FGT60FTK2209A001",
        "FGT60FTK2209A099",
    }


@pytest.mark.integration
@pytest.mark.anyio
async def test_register_from_config_endpoint_accepts_manual_serial(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    client = await ClientFactory.create(db_session)
    profiles, _ = await _isolate_system_profiles(db_session)
    user = await UserFactory.create_user(db_session, with_credentials=False)
    previous_user = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=user.id,
        email="offline-serial@example.com",
        is_superuser=True,
        permissions={"devices:create"},
    )
    app.dependency_overrides[get_event_publisher] = lambda: AsyncMock()
    try:
        missing = await async_client.post(
            "/api/v1/devices/from-config",
            data={"client_id": str(client.id)},
            files={"file": ("backup.conf", OFFLINE_STANDALONE_CONF, "text/plain")},
        )
        created = await async_client.post(
            "/api/v1/devices/from-config",
            data={"client_id": str(client.id), "serial_number": "FGT40FTK2300D005"},
            files={"file": ("backup.conf", OFFLINE_STANDALONE_CONF, "text/plain")},
        )
        duplicate = await async_client.post(
            "/api/v1/devices/from-config",
            data={"client_id": str(client.id), "serial_number": "fgt40ftk2300d005"},
            files={"file": ("backup.conf", OFFLINE_STANDALONE_CONF, "text/plain")},
        )
    finally:
        app.dependency_overrides.pop(get_event_publisher, None)
        if previous_user is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous_user

    assert missing.status_code == 422
    assert missing.json()["error"]["code"] == "INVALID_DEVICE_CONFIG_FILE"
    assert created.status_code == 201, created.text
    assert created.json()["serial_number"] == "FGT40FTK2300D005"
    assert {audit["profile_id"] for audit in created.json()["initial_audits"]} == {
        str(profile.id) for profile in profiles
    }
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "DEVICE_ALREADY_EXISTS"
