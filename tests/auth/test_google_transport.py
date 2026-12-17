from io import BytesIO
from threading import get_ident
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from google.auth.exceptions import TransportError
from urllib3.connectionpool import HTTPSConnectionPool
from urllib3.exceptions import SSLError
from urllib3.response import HTTPResponse

from app.auth import service
from app.auth.exceptions import GoogleAuthUnavailableError, InvalidGoogleTokenError
from app.core.handlers import register_exception_handlers


@pytest.mark.unit
def test_google_transport_failure_returns_service_unavailable(monkeypatch):
    verifier = Mock(side_effect=TransportError("TLS connection interrupted"))
    monkeypatch.setattr(service.id_token, "verify_oauth2_token", verifier)
    test_app = FastAPI()
    register_exception_handlers(test_app)

    @test_app.post("/google")
    def google():
        return service.verify_google_token("test-token")

    with TestClient(test_app) as client:
        response = client.post("/google")
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "GOOGLE_AUTH_UNAVAILABLE"
    assert "TLS" not in response.text


@pytest.mark.unit
def test_invalid_google_token_remains_invalid(monkeypatch):
    monkeypatch.setattr(
        service.id_token, "verify_oauth2_token",
        Mock(side_effect=ValueError("Expired token")),
    )
    assert service.verify_google_token("expired-token") is None


@pytest.mark.unit
def test_google_verification_preserves_audience_and_secure_bounded_transport(monkeypatch):
    payload = {"sub": "google-id", "email_verified": True}
    captured = {}

    def verify(token, request, audience):
        captured["token"] = token
        captured["audience"] = audience
        captured["timeout"] = request.keywords["timeout"]
        session = request.func.session
        captured["verify"] = session.verify
        captured["retries"] = session.get_adapter("https://").max_retries
        return payload

    monkeypatch.setattr(service.id_token, "verify_oauth2_token", verify)
    assert service.verify_google_token("test-token") == payload
    assert captured["audience"] == service.settings.GOOGLE_CLIENT_ID
    assert captured["token"] == "test-token"
    assert captured["verify"] is True
    assert captured["timeout"] == 5
    retry = captured["retries"]
    assert retry.total == 2
    assert retry.allowed_methods == frozenset({"GET"})
    assert retry.respect_retry_after_header is False


@pytest.mark.unit
@pytest.mark.parametrize("failures", [1, 3])
def test_google_certificate_tls_retries_are_bounded(monkeypatch, failures):
    transport = Mock(side_effect=[
        *[SSLError("UNEXPECTED_EOF_WHILE_READING") for _ in range(failures)],
        HTTPResponse(body=BytesIO(b"{}"), status=200, preload_content=False),
    ])
    monkeypatch.setattr(HTTPSConnectionPool, "_make_request", transport)

    def verify(token, request, audience):
        response = request("https://www.googleapis.com/oauth2/v1/certs", method="GET")
        assert response.status == 200
        return {"sub": "verified-id"}

    monkeypatch.setattr(service.id_token, "verify_oauth2_token", verify)
    if failures == 1:
        assert service.verify_google_token("test-token") == {"sub": "verified-id"}
        assert transport.call_count == 2
    else:
        with pytest.raises(GoogleAuthUnavailableError):
            service.verify_google_token("test-token")
        assert transport.call_count == 3


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize("flow", ["login", "password"])
@pytest.mark.parametrize("failure", [TransportError, ValueError])
async def test_google_flows_fail_before_account_changes_without_blocking_loop(monkeypatch, flow, failure):
    main_thread = get_ident()
    db, publisher, users_api = AsyncMock(), AsyncMock(), AsyncMock()
    auth = service.AuthService(db, publisher, users_api)

    def verify(*args):
        assert get_ident() != main_thread
        raise failure("Verification failed")

    monkeypatch.setattr(service.id_token, "verify_oauth2_token", verify)
    expected = GoogleAuthUnavailableError if failure is TransportError else InvalidGoogleTokenError
    with pytest.raises(expected):
        if flow == "login":
            await auth.authenticate_google_user("test-token", Mock())
        else:
            await auth.set_password_for_google_pending_user("test-token", "test-password")
    assert not db.mock_calls
    assert not publisher.mock_calls
    assert not users_api.mock_calls
