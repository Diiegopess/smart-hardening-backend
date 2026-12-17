import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app.devices.models import InterfaceRole, InterfaceType, PlatformType
from app.devices.schemas import (
    DeviceBase,
    DeviceConfigRegistrationResponse,
    DeviceCreate,
    DeviceInterfaceCreate,
    DeviceInterfaceResponse,
    DeviceResponse,
)


def device_response_data() -> dict:
    now = datetime.now(timezone.utc)
    return {
        "id": uuid.uuid4(),
        "name": "FW-TEST",
        "fortios_version": "7.4",
        "has_vdom_enabled": False,
        "is_active": True,
        "created_at": now,
        "updated_at": now,
    }


def test_interface_create_defaults_and_partition():
    interface = DeviceInterfaceCreate(name="port1", type="physical")

    assert interface.type is InterfaceType.PHYSICAL
    assert interface.role is InterfaceRole.UNDEFINED
    assert interface.is_management is False
    assert interface.partition_id is None

    partition_id = uuid.uuid4()
    assigned = DeviceInterfaceCreate(
        name="wan1",
        type=InterfaceType.AGGREGATE,
        role=InterfaceRole.WAN,
        is_management=True,
        partition_id=str(partition_id),
    )
    assert assigned.partition_id == partition_id
    assert assigned.is_management is True
    assert assigned.role is InterfaceRole.WAN


@pytest.mark.parametrize(
    "values",
    [
        {"name": "port1", "type": "invalid"},
        {"name": "port1", "type": "physical", "role": "invalid"},
        {"name": "port1"},
        {"type": "physical"},
    ],
)
def test_interface_rejects_invalid_or_missing_fields(values):
    with pytest.raises(ValidationError):
        DeviceInterfaceCreate.model_validate(values)


@pytest.mark.parametrize("schema", [DeviceBase, DeviceCreate])
def test_device_input_capabilities_and_defaults(schema):
    values = {"name": "FW-TEST", "host": "192.0.2.1", "api_token": "test-token-value"}
    device = schema.model_validate(values)
    assert device.platform_type is PlatformType.HARDWARE
    assert device.hardware_model is None
    assert device.has_disk is None
    assert device.max_vdoms is None
    assert device.api_capabilities is None

    values.update(
        platform_type="virtual",
        hardware_model="FortiGate-VM",
        has_disk=False,
        max_vdoms=10,
        api_capabilities={"monitor": True, "versions": ["v2"], "limit": 10},
    )
    device = schema.model_validate(values)
    assert device.platform_type is PlatformType.VIRTUAL
    assert device.hardware_model == "FortiGate-VM"
    assert device.has_disk is False
    assert device.max_vdoms == 10
    assert device.api_capabilities == values["api_capabilities"]


def test_device_response_defaults_and_independent_interface_lists():
    values = device_response_data()
    first = DeviceResponse.model_validate(values)
    second = DeviceResponse.model_validate(values)

    assert first.platform_type is PlatformType.HARDWARE
    assert first.hardware_model is None
    assert first.has_disk is None
    assert first.max_vdoms is None
    assert first.api_capabilities is None
    assert first.interfaces == []
    assert first.interfaces is not second.interfaces


def test_nested_interface_serialization_from_attributes():
    values = device_response_data()
    values["os_version"] = values.pop("fortios_version")
    values["has_partitions_enabled"] = values.pop("has_vdom_enabled")
    interface = SimpleNamespace(
        id=uuid.uuid4(),
        device_id=values["id"],
        partition_id=uuid.uuid4(),
        name="port1",
        type=InterfaceType.HARD_SWITCH,
        role=InterfaceRole.LAN,
        is_management=True,
        last_synced_at=values["created_at"],
        created_at=values["created_at"],
    )
    values.update(
        platform_type=PlatformType.VIRTUAL,
        hardware_model="FortiGate-VM",
        has_disk=True,
        max_vdoms=10,
        api_capabilities={"monitor": True},
        interfaces=[interface],
    )
    response = DeviceResponse.model_validate(SimpleNamespace(**values))

    assert isinstance(response.interfaces[0], DeviceInterfaceResponse)
    assert response.interfaces[0].partition_id == interface.partition_id
    serialized = response.model_dump(mode="json")
    assert serialized["platform_type"] == "virtual"
    assert serialized["hardware_model"] == "FortiGate-VM"
    assert serialized["has_disk"] is True
    assert serialized["max_vdoms"] == 10
    assert serialized["api_capabilities"] == {"monitor": True}
    assert serialized["interfaces"] == [
        {
            "id": str(interface.id),
            "device_id": str(interface.device_id),
            "partition_id": str(interface.partition_id),
            "name": "port1",
            "type": "hard_switch",
            "role": "lan",
            "is_management": True,
            "last_synced_at": serialized["created_at"],
            "created_at": serialized["created_at"],
        }
    ]
    assert response.fortios_version == "7.4"
    assert response.has_vdom_enabled is False


def test_config_registration_inherits_capabilities_and_interfaces():
    values = device_response_data()
    values.update(detected_model="FortiGate", platform_type="virtual")
    response = DeviceConfigRegistrationResponse.model_validate(values)

    assert response.platform_type is PlatformType.VIRTUAL
    assert response.interfaces == []
