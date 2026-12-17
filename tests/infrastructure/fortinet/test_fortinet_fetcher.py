import pytest
import respx
import httpx
from unittest.mock import patch

from app.infrastructure.integrations.fortinet.fetcher import FortinetConfigFetcher
from app.infrastructure.integrations.exceptions import IntegrationHTTPError


@pytest.mark.unit
@respx.mock
async def test_fetcher_normalizes_by_default_and_can_return_raw_fields():
    respx.get("https://192.0.2.1:443/api/v2/cmdb/test/demo").mock(
        return_value=httpx.Response(200, json={"results": {"old-mode": "active"}})
    )
    fetcher = FortinetConfigFetcher()
    fetcher.provider._entity_sections["test/demo"] = {
        "field_aliases": {"mode": ["old-mode"]},
        "defaults": [{"version_constraint": "*", "values": {"enabled": "yes"}}],
    }
    args = {
        "host": "192.0.2.1", "port": 443, "api_token": "test-token",
        "endpoint_targets": {"test/demo": None},
        "api_capabilities": {"test/demo": {"endpoint": "cmdb/test/demo"}},
    }
    normalized = await fetcher.fetch_endpoints_data(**args)
    raw = await fetcher.fetch_endpoints_data(**args, normalize=False)
    assert normalized["test/demo"]["results"] == {"mode": "active", "enabled": "yes"}
    assert raw["test/demo"]["results"] == {"old-mode": "active"}




@pytest.mark.unit
@respx.mock
async def test_fetcher_propagates_endpoint_http_errors_instead_of_returning_empty_data():
    respx.get("https://192.168.1.99:443/api/v2/cmdb/system/interface").mock(
        return_value=httpx.Response(403, text="permission denied")
    )
    fetcher = FortinetConfigFetcher()

    with pytest.raises(IntegrationHTTPError):
        await fetcher.fetch_endpoints_data(
            host="192.168.1.99",
            port=443,
            api_token="dummy-token",
            endpoints=["api/v2/cmdb/system/interface"],
            fortios_version="v7.2.4",
        )




@pytest.mark.unit
@respx.mock
async def test_fetcher_does_not_fallback_other_global_endpoints_after_424():
    route = respx.get(
        "https://192.168.1.99:443/api/v2/cmdb/system/interface"
    ).mock(return_value=httpx.Response(424, text="global context unavailable"))
    fetcher = FortinetConfigFetcher()

    with pytest.raises(IntegrationHTTPError) as exc_info:
        await fetcher.fetch_endpoints_data(
            host="192.168.1.99",
            port=443,
            api_token="dummy-token",
            endpoint_targets={"system/interface": "global"},
            fortios_version="v7.2.13",
        )

    assert route.called
    assert len(route.calls) == 1
    assert route.calls[0].request.url.params["vdom"] == "global"
    assert exc_info.value.status_code == 424


@pytest.mark.unit
@pytest.mark.parametrize("vdom", ["root", "CONTABLE"])
@respx.mock
async def test_interface_request_preserves_requested_vdom(vdom):
    route = respx.get(
        "https://192.0.2.1:443/api/v2/cmdb/system/interface",
        params={"include_default": "1", "vdom": vdom},
    ).mock(return_value=httpx.Response(200, json={"results": []}))

    await FortinetConfigFetcher().fetch_endpoints_data(
        host="192.0.2.1",
        port=443,
        api_token="test-token",
        endpoint_targets={"system/interface": vdom},
        fortios_version="7.2.8",
        has_vdom_enabled=True,
    )

    assert route.call_count == 1


@pytest.mark.unit
@pytest.mark.parametrize("scope,has_vdom,expected_vdom", [
    ("vdom", True, "CONTABLE"),
    ("chassis", True, None),
    ("management", True, None),
    ("vdom", False, None),
])
@respx.mock
async def test_fetcher_uses_persisted_endpoint_params_and_scope_without_catalog(
    scope, has_vdom, expected_vdom
):
    params = {"persisted_parameter": "saved"}
    if expected_vdom:
        params["vdom"] = expected_vdom
    route = respx.get(
        "https://192.0.2.1:443/api/v2/cmdb/persisted/resource", params=params
    ).mock(return_value=httpx.Response(200, json={"results": []}))
    capabilities = {"system/interface": {
        "endpoint": "cmdb/persisted/resource",
        "params": {"persisted_parameter": "saved"},
        "scope_context": scope,
    }}
    fetcher = FortinetConfigFetcher()
    with patch.object(
        fetcher.provider, "resolve_endpoint", side_effect=AssertionError("Catalog used")
    ):
        result = await fetcher.fetch_endpoints_data(
            host="192.0.2.1", port=443, api_token="test-token",
            endpoint_targets={"system/interface": "CONTABLE"},
            fortios_version="99.9", has_vdom_enabled=has_vdom,
            api_capabilities=capabilities,
        )
    assert result == {"system/interface": {"results": []}}
    assert route.call_count == 1
    assert capabilities["system/interface"]["params"] == {"persisted_parameter": "saved"}
    assert "action" not in route.calls[0].request.url.params


@pytest.mark.unit
@respx.mock
async def test_fetcher_never_falls_back_to_catalog_when_persisted_map_is_empty():
    fetcher = FortinetConfigFetcher()
    with pytest.raises(ValueError, match="Missing persisted API capability"):
        await fetcher.fetch_endpoints_data(
            host="192.0.2.1", port=443, api_token="test-token",
            endpoint_targets={"system/interface": "root"}, api_capabilities={},
        )
    assert len(respx.calls) == 0