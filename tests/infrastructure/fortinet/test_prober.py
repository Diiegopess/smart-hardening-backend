import asyncio
from typing import Any

import httpx
import pytest

from app.infrastructure.integrations.exceptions import IntegrationConnectionError
from app.infrastructure.integrations.fortinet.prober import FortinetProber
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider


@pytest.mark.unit
@pytest.mark.anyio
async def test_unreachable_firewall_uses_ten_second_async_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    heartbeat = asyncio.Event()
    client_options: dict[str, Any] = {}

    class TimeoutClient:
        def __init__(self, **kwargs: Any) -> None:
            client_options.update(kwargs)

        async def __aenter__(self) -> "TimeoutClient":
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def get(self, *args: Any, **kwargs: Any) -> httpx.Response:
            await asyncio.wait_for(heartbeat.wait(), timeout=1)
            raise httpx.ConnectTimeout("firewall did not respond")

    monkeypatch.setattr(httpx, "AsyncClient", TimeoutClient)

    async def event_loop_heartbeat() -> None:
        await asyncio.sleep(0)
        heartbeat.set()

    async def run_probe() -> None:
        with pytest.raises(IntegrationConnectionError) as error:
            await FortinetProber().probe("192.0.2.10", 443, "test-token")
        assert isinstance(error.value.details, dict)
        assert error.value.details["timeout_seconds"] == 10.0
        assert "timed out" in str(error.value)

    await asyncio.gather(run_probe(), event_loop_heartbeat())
    configured_timeout = client_options["timeout"]
    assert isinstance(configured_timeout, httpx.Timeout)
    assert {
        configured_timeout.connect,
        configured_timeout.read,
        configured_timeout.write,
        configured_timeout.pool,
    } == {10.0}


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize("envelope", ["root", "dict", "list"])
async def test_registration_reads_status_and_maps_catalog_without_endpoint_probes(
    respx_mock, envelope
):
    status = {
        "model_name": "FortiGate",
        "model_number": "100F",
        "serial_number": "FG100FTK22000456",
        "version": "v7.4.2,build2571",
        "has_disk": False,
        "vm": True,
        "max_vdoms": "10",
        "vdom_mode": "multi-vdom",
    }
    if envelope == "dict":
        payload = {"results": status}
    elif envelope == "list":
        payload = {"results": [status]}
    else:
        payload = status
    route = respx_mock.get("https://firewall.test:443/api/v2/monitor/system/status").mock(
        return_value=httpx.Response(200, json=payload)
    )

    result = await FortinetProber().probe_registration("firewall.test", 443, "test-token")

    assert result.is_reachable
    assert result.hardware_model == "FortiGate 100F"
    assert result.platform_type.value == "virtual"
    assert result.os_version == status["version"]
    assert result.detected_version == status["version"]
    assert result.serial_number == status["serial_number"]
    assert result.has_disk is False
    assert result.max_vdoms == 10
    assert result.api_capabilities == FortinetSyntaxProvider().get_api_capabilities(status["version"])
    assert route.call_count == 1
    assert len(respx_mock.calls) == 1


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "disk,limit,expected_disk,expected_limit",
    [
        ("available", 10, True, 10),
        ("not available", "0", False, 0),
        (None, None, None, None),
        ("unknown", "invalid", None, None),
        (False, True, False, None),
    ],
)
async def test_status_preserves_unknown_capabilities_and_parses_api_aliases(
    respx_mock, disk, limit, expected_disk, expected_limit
):
    respx_mock.get("https://firewall.test/api/v2/monitor/system/status").mock(
        return_value=httpx.Response(
            200,
            json={
                "version": "7.2.8",
                "serial": "FG100FTK22000456",
                "results": {
                    "model": "FG100F",
                    "log_disk_status": disk,
                    "vdom_max": limit,
                    "vdom-mode": "standalone",
                },
            },
        )
    )
    result = await FortinetProber().probe("firewall.test", 443, "test-token")
    assert result.hardware_model == "FG100F"
    assert result.has_disk is expected_disk
    assert result.max_vdoms == expected_limit
    assert result.serial_number == "FG100FTK22000456"
    assert result.os_version == "7.2.8"


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize("version", [None, "v7.6.1"])
async def test_unmapped_version_does_not_fabricate_catalog_capabilities(
    respx_mock, caplog, version
):
    respx_mock.get("https://firewall.test/api/v2/monitor/system/status").mock(
        return_value=httpx.Response(
            200, json={"results": {"version": version, "vdom_mode": "standalone"}}
        )
    )
    result = await FortinetProber().probe("firewall.test", 443, "test-token")
    assert result.is_reachable
    assert result.os_version == version
    assert result.api_capabilities is None
    assert result.hardware_model is None
    assert result.serial_number is None
    assert result.has_disk is None
    assert result.max_vdoms is None
    assert "API capabilities unavailable" in caplog.text


@pytest.mark.unit
@pytest.mark.asyncio
async def test_http_403_is_reported_as_failed_connectivity(respx_mock):
    respx_mock.get("https://firewall.test/api/v2/monitor/system/status").mock(
        return_value=httpx.Response(403)
    )
    result = await FortinetProber().probe_registration("firewall.test", 443, "test-token")
    assert result.is_reachable is False
    assert result.status_code == 403
    assert result.api_capabilities is None


@pytest.mark.unit
@pytest.mark.parametrize(
    "value,expected",
    [(True, "virtual"), (False, "hardware"), ("virtual", "virtual"),
     ("hardware", "hardware"), ("0", "hardware"), (None, None), ("unknown", None)],
)
def test_platform_type_comes_from_status_not_serial(value, expected):
    result = FortinetProber._platform_type(value)
    assert (result.value if result is not None else None) == expected
