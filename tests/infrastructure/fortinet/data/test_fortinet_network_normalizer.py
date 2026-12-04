import pytest
from app.infrastructure.integrations.fortinet.normalizers.network_normalizer import FortinetNetworkNormalizer


@pytest.fixture
def normalizer():
    return FortinetNetworkNormalizer()


@pytest.mark.unit
def test_resolve_wan_by_explicit_role(normalizer: FortinetNetworkNormalizer):
    interfaces_payload = {
        "results": [
            {"name": "lan", "role": "lan", "allowaccess": "ping https", "status": "up"},
            {"name": "wan1", "role": "wan", "allowaccess": "ping", "status": "up", "ip": "190.1.2.3 255.255.255.0"},
        ]
    }
    result = normalizer.resolve_wan_interface(interfaces_payload)

    assert result is not None
    assert result.name == "wan1"
    assert result.detection_method == "explicit_role"
    assert "ping" in result.allowaccess
    assert "https" not in result.allowaccess


@pytest.mark.unit
def test_resolve_wan_by_default_route_when_role_undefined(normalizer: FortinetNetworkNormalizer):
    # Caso crítico: interfaces empresariales tipo port1, port2 sin rol asignado
    interfaces_payload = {
        "results": [
            {"name": "port1", "role": "undefined", "allowaccess": "ping ssh", "status": "up"},
            {"name": "port2", "role": "undefined", "allowaccess": "", "status": "up"},
        ]
    }
    routing_payload = {
        "results": [
            {"dst": "192.168.1.0/24", "interface": "port2"},
            {"dst": "0.0.0.0/0", "interface": "port1", "gateway": "200.1.1.1"},
        ]
    }
    result = normalizer.resolve_wan_interface(interfaces_payload, routing_data=routing_payload)

    assert result is not None
    assert result.name == "port1"
    assert result.detection_method == "default_route"
    assert "ssh" in result.allowaccess


@pytest.mark.unit
def test_resolve_wan_by_name_fallback(normalizer: FortinetNetworkNormalizer):
    interfaces_payload = {
        "results": [
            {"name": "internal", "status": "up"},
            {"name": "wan1", "status": "up", "allowaccess": "https"},
        ]
    }

    result = normalizer.resolve_wan_interface(
        interfaces_payload,
        routing_data=None,
    )

    assert result is not None
    assert result.name == "wan1"
    assert result.detection_method == "name_heuristic"


@pytest.mark.unit
def test_filter_wan_interfaces_uses_names_not_port_numbers(normalizer):
    interfaces = [
        {"name": "internal", "allowaccess": "https"},
        {"name": "port2", "allowaccess": "https", "status": "up"},
        {"name": "wan1", "allowaccess": "ping", "status": "up"},
        {"name": "wan2", "allowaccess": "ssh", "status": "down"},
    ]

    selected = normalizer.filter_wan_interfaces(interfaces)

    assert [interface["name"] for interface in selected] == ["wan1"]


@pytest.mark.unit
def test_filter_wan_interfaces_does_not_fallback_to_unmatched_lan(normalizer):
    selected = normalizer.filter_wan_interfaces(
        [{"name": "internal"}, {"name": "port3"}],
    )
    assert selected == []