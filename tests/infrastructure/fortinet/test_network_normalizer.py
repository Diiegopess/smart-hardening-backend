import pytest

from app.infrastructure.integrations.fortinet.normalizers.network_normalizer import (
    FortinetNetworkNormalizer,
)
from app.devices.models import InterfaceRole, InterfaceType
from app.devices.schemas import DeviceInterfaceCreate


@pytest.mark.unit
@pytest.mark.parametrize(
    ("interfaces", "routes", "expected_name", "method"),
    [
        (
            [
                {"name": "port1", "role": "wan", "status": "up"},
                {"name": "port2", "status": "up"},
            ],
            [{"dst": "0.0.0.0/0", "interface": "port2"}],
            "port2",
            "default_route",
        ),
        (
            [
                {"name": "port1", "status": "up"},
                {"name": "port2", "status": "up"},
            ],
            [{"dst": "0.0.0.0/0", "interface": "port2"}],
            "port2",
            "default_route",
        ),
        (
            [
                {"name": "internal", "status": "up"},
                {"name": "wan1", "status": "up"},
            ],
            None,
            "wan1",
            "name_heuristic",
        ),
    ],
)
def test_resolve_wan_interface_uses_detection_cascade(
    interfaces: list[dict[str, str]],
    routes: list[dict[str, str]] | None,
    expected_name: str,
    method: str,
) -> None:
    resolved = FortinetNetworkNormalizer().resolve_wan_interface(
        {"results": interfaces},
        routing_data={"results": routes} if routes is not None else None,
    )

    assert resolved is not None
    assert resolved.name == expected_name
    assert resolved.detection_method == method


@pytest.mark.unit
@pytest.mark.parametrize(
    ("raw_value", "expected"),
    [
        (" HTTPS   Ping ssh ", ["https", "ping", "ssh"]),
        ([" HTTPS ", "Ping", "", None], ["https", "ping"]),
        (None, []),
        (42, []),
    ],
)
def test_allowaccess_tokens_are_normalized(
    raw_value: object, expected: list[str]
) -> None:
    assert (
        FortinetNetworkNormalizer.extract_allowaccess_tokens(raw_value) == expected
    )


@pytest.mark.unit
@pytest.mark.parametrize("wrapped", [False, True])
def test_normalize_interface_inventory_filters_types_but_keeps_disabled_ports(wrapped):
    interfaces = [
        {"name": "wan1", "type": "physical", "status": "down"},
        {"name": "lan", "type": "hard-switch"},
        {"name": "uplink", "type": "aggregate", "role": "wan"},
        {"name": "vlan10", "type": "vlan", "role": "wan"},
        {"name": "ipsec", "type": "tunnel"},
        {"name": "loop", "type": "loopback"},
        {"name": "software-switch", "type": "switch"},
        {"name": "unknown"},
    ]
    payload = {"results": interfaces} if wrapped else interfaces
    result = FortinetNetworkNormalizer().normalize_interfaces(payload)

    assert [interface.name for interface in result] == ["wan1", "lan", "uplink"]
    assert [interface.type for interface in result] == [
        InterfaceType.PHYSICAL, InterfaceType.HARD_SWITCH, InterfaceType.AGGREGATE
    ]
    assert [interface.role for interface in result] == [
        InterfaceRole.WAN, InterfaceRole.LAN, InterfaceRole.WAN
    ]
    for interface in result:
        assert DeviceInterfaceCreate.model_validate(interface.model_dump()).name == interface.name


@pytest.mark.unit
@pytest.mark.parametrize(
    "name,raw_type,role,expected_role,is_management",
    [
        ("mgmt", "physical", None, InterfaceRole.UNDEFINED, True),
        ("MGMT1", "PHYSICAL", "lan", InterfaceRole.LAN, True),
        ("port9", "mgmt", None, InterfaceRole.UNDEFINED, True),
        ("dmz2", "hard_switch", "", InterfaceRole.DMZ, False),
        ("wan1", "physical", "lan", InterfaceRole.LAN, False),
        ("wan2", "physical", "undefined", InterfaceRole.WAN, False),
        ("lan1", "physical", "unknown", InterfaceRole.LAN, False),
        ("port1", "physical", "", InterfaceRole.UNDEFINED, False),
        ("port2", "physical", " DMZ ", InterfaceRole.DMZ, False),
        ("not-wan", "physical", "", InterfaceRole.UNDEFINED, False),
    ],
)
def test_inventory_role_and_management_detection(
    name, raw_type, role, expected_role, is_management
):
    result = FortinetNetworkNormalizer().normalize_interfaces(
        {"results": {"name": name, "type": raw_type, "role": role}}
    )
    assert len(result) == 1
    assert result[0].role is expected_role
    assert result[0].is_management is is_management


@pytest.mark.unit
def test_inventory_does_not_promote_management_named_vlans():
    result = FortinetNetworkNormalizer().normalize_interfaces(
        [{"name": "mgmt", "type": "vlan"}, {"name": "mgmt1", "type": "tunnel"}]
    )
    assert result == []


@pytest.mark.unit
def test_inventory_logs_and_skips_malformed_entries(caplog):
    result = FortinetNetworkNormalizer().normalize_interfaces(
        [None, {"name": " ", "type": "physical"}, {"name": "port1", "type": "physical"}]
    )
    assert [interface.name for interface in result] == ["port1"]
    assert "non-object entry" in caplog.text
    assert "valid name" in caplog.text


@pytest.mark.unit
def test_wan_filter_prefers_explicit_roles_and_never_guesses_port1():
    normalizer = FortinetNetworkNormalizer()
    assert normalizer.filter_wan_interfaces([{"name": "port1"}]) == []
    assert normalizer.filter_wan_interfaces([{"name": "wan1", "role": "lan"}]) == []
    aliased = {"name": "port7", "alias": "WAN uplink"}
    assert normalizer.filter_wan_interfaces([aliased]) == [aliased]
    interfaces = [{"name": "wan1"}, {"name": "port8", "role": "wan"}]
    assert normalizer.filter_wan_interfaces(interfaces) == [interfaces[1]]
