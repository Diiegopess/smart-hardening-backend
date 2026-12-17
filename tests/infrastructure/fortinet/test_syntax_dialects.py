import pytest

from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider


@pytest.mark.unit
@pytest.mark.parametrize(
    ("firmware", "expected_endpoint"),
    [
        ("v6.4.15", "cmdb/user/setting"),
        ("v7.2.8", "cmdb/system/automation-stitch"),
    ],
)
def test_fabric_quarantine_endpoint_tracks_fortios_dialect(
    firmware: str,
    expected_endpoint: str,
) -> None:
    provider = FortinetSyntaxProvider()

    endpoint, params, effective_vdom = provider.resolve_endpoint(
        "cmdb/fabric/quarantine",
        fortios_version=firmware,
        target_vdom="root",
    )

    assert endpoint == expected_endpoint
    assert params == {"include_default": "1"}
    assert effective_vdom == "root"


@pytest.mark.unit
@pytest.mark.parametrize("firmware", ["6.4.15", "7.0.14", "7.2.8", "7.4.2"])
@pytest.mark.parametrize("vdom", ["root", "CONTABLE"])
def test_imported_ssl_vpn_entity_resolves_to_cmdb(firmware, vdom):
    endpoint, params, effective_vdom = FortinetSyntaxProvider().resolve_endpoint(
        "vpn/ssl/settings",
        fortios_version=firmware,
        target_vdom=vdom,
        has_vdom_enabled=True,
    )

    assert endpoint == "cmdb/vpn.ssl/settings"
    assert params == {"include_default": "1"}
    assert effective_vdom == vdom
