import ssl
from types import SimpleNamespace
import uuid

import httpx
import pytest
from pydantic import ValidationError

from app.core.config import Settings, settings
from app.infrastructure.integrations.fortinet.client import FortiOSRawHttpClient
from app.infrastructure.integrations.fortinet.fetcher import FortinetConfigFetcher
from app.infrastructure.integrations.fortinet.prober import FortinetProber


class FakeResponse:
    status_code = 200
    text = '{"results": {"serial": "FGT-test", "version": "7.4"}}'
    encoding = None

    def json(self):
        return {"results": {"serial": "FGT-test", "version": "7.4"}}

    def raise_for_status(self):
        return None


class FakeAsyncClient:
    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.calls = []
        self.instances.append(self)

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        return None

    async def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return FakeResponse()


@pytest.mark.unit
def test_settings_load_fortinet_ssl_from_environment(monkeypatch):
    monkeypatch.setenv("FORTINET_VERIFY_SSL", "true")

    test_settings = Settings(
        _env_file=None,
        SECRET_KEY="test-secret-key",
        DATABASE_URL="postgresql+asyncpg://test:test@localhost/test",
        FIRST_SUPERUSER_PASSWORD="test-superuser-password",
    )

    assert test_settings.FORTINET_VERIFY_SSL is True


@pytest.mark.unit
def test_settings_default_to_fortinet_certificate_validation(monkeypatch):
    monkeypatch.delenv("FORTINET_VERIFY_SSL", raising=False)
    test_settings = Settings(
        _env_file=None,
        SECRET_KEY="test-secret-key",
        DATABASE_URL="postgresql+asyncpg://test:test@localhost/test",
        FIRST_SUPERUSER_PASSWORD="test-superuser-password",
    )

    assert test_settings.FORTINET_VERIFY_SSL is True


@pytest.mark.unit
def test_settings_reject_insecure_fortinet_ssl_in_production():
    with pytest.raises(ValidationError, match="FORTINET_VERIFY_SSL"):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            FORTINET_VERIFY_SSL=False,
            SECRET_KEY="test-secret-key",
            DATABASE_URL="postgresql+asyncpg://test:test@localhost/test",
            FIRST_SUPERUSER_PASSWORD="test-superuser-password",
        )


@pytest.mark.unit
def test_fortinet_raw_client_defaults_to_certificate_validation(monkeypatch):
    monkeypatch.setattr(settings, "FORTINET_VERIFY_SSL", True)
    client = FortiOSRawHttpClient(
        host="firewall.example.test",
        port=443,
        token="fortigate-api-token",
    )

    context = client._get_ssl_context()

    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert client._get_headers()["Authorization"] == "Bearer fortigate-api-token"


@pytest.mark.unit
@pytest.mark.asyncio
async def test_raw_client_never_sends_access_token_in_query(monkeypatch):
    FakeAsyncClient.instances.clear()
    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(settings, "FORTINET_VERIFY_SSL", True)
    client = FortiOSRawHttpClient(
        host="firewall.example.test",
        port=443,
        token="fortigate-api-token",
    )

    response = await client.get_raw_text(
        "api/v2/cmdb/system/global",
        params={"vdom": "root", "access_token": "query-token"},
    )

    transport = FakeAsyncClient.instances[-1]
    request_params = transport.calls[0][1]["params"]
    assert response == FakeResponse.text
    assert "access_token" not in request_params
    assert transport.calls[0][1]["headers"]["Authorization"] == (
        "Bearer fortigate-api-token"
    )
    assert transport.kwargs["verify"].verify_mode == ssl.CERT_REQUIRED


@pytest.mark.unit
@pytest.mark.asyncio
async def test_prober_verifies_tls_and_sends_token_only_in_header(monkeypatch):
    FakeAsyncClient.instances.clear()
    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(settings, "FORTINET_VERIFY_SSL", True)

    result = await FortinetProber().probe(
        host="firewall.example.test",
        port=443,
        api_token="fortigate-api-token",
    )

    transport = FakeAsyncClient.instances[-1]
    assert result.is_reachable is True
    assert transport.kwargs["verify"].verify_mode == ssl.CERT_REQUIRED
    assert all(
        "access_token" not in (request_kwargs.get("params") or {})
        for _, request_kwargs in transport.calls
    )
    assert transport.calls[0][1]["headers"]["Authorization"] == (
        "Bearer fortigate-api-token"
    )


@pytest.mark.unit
@pytest.mark.asyncio
async def test_hardening_fetcher_uses_environment_ssl_setting(monkeypatch):
    FakeAsyncClient.instances.clear()
    monkeypatch.setattr(httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(settings, "FORTINET_VERIFY_SSL", True)

    fetcher = FortinetConfigFetcher()
    await fetcher.fetch_endpoints_data(
        host="firewall.example.test",
        port=443,
        api_token="fortigate-api-token",
        endpoints=["api/v2/cmdb/system/global"],
    )

    transport = FakeAsyncClient.instances[-1]
    assert transport.kwargs["verify"].verify_mode == ssl.CERT_REQUIRED
