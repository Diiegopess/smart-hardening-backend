import pytest
from fastapi import HTTPException, Response
from pydantic import ValidationError
from starlette.requests import Request

from app.auth.router import (
    _clear_refresh_cookie,
    _set_refresh_cookie,
    _token_response_with_refresh_cookie,
    _validate_cookie_request_origin,
)
from app.core.config import Settings, settings


def _request_with_origin(origin: str | None) -> Request:
    headers = []
    if origin is not None:
        headers.append((b"origin", origin.encode("ascii")))
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/auth/refresh",
            "headers": headers,
            "query_string": b"",
            "server": ("testserver", 80),
            "client": ("testclient", 50000),
            "scheme": "http",
        }
    )


@pytest.mark.unit
def test_refresh_cookie_is_http_only_secure_and_auth_path_scoped(monkeypatch):
    monkeypatch.setattr(settings, "AUTH_REFRESH_COOKIE_SECURE", True)
    response = Response()

    _set_refresh_cookie(response, "refresh-secret")

    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "secure" in cookie
    assert "samesite=lax" in cookie
    assert "path=/api/v1/auth" in cookie


@pytest.mark.unit
def test_token_response_keeps_refresh_token_out_of_json(monkeypatch):
    monkeypatch.setattr(settings, "AUTH_REFRESH_COOKIE_SECURE", True)
    response = Response()

    token_response = _token_response_with_refresh_cookie(
        {
            "access_token": "access-secret",
            "refresh_token": "refresh-secret",
            "token_type": "bearer",
            "requires_password_setup": False,
        },
        response,
    )

    assert "refresh_token" not in token_response.model_dump()
    assert "refresh-secret" not in token_response.model_dump_json()
    assert "httponly" in response.headers["set-cookie"].lower()


@pytest.mark.unit
def test_logout_clears_refresh_cookie_with_matching_path():
    response = Response()

    _clear_refresh_cookie(response)

    cookie = response.headers["set-cookie"].lower()
    assert "max-age=0" in cookie
    assert "path=/api/v1/auth" in cookie


@pytest.mark.unit
def test_cookie_session_endpoints_reject_untrusted_or_missing_origins(monkeypatch):
    monkeypatch.setattr(settings, "BACKEND_CORS_ORIGINS", ["https://app.example.test"])

    _validate_cookie_request_origin(_request_with_origin("https://app.example.test"))

    with pytest.raises(HTTPException) as error:
        _validate_cookie_request_origin(_request_with_origin("https://attacker.example"))
    assert error.value.status_code == 403

    with pytest.raises(HTTPException) as error:
        _validate_cookie_request_origin(_request_with_origin(None))
    assert error.value.status_code == 403


@pytest.mark.unit
def test_production_requires_secure_refresh_cookie():
    production_settings = settings.model_dump()
    production_settings.update(
        ENVIRONMENT="production",
        AUTH_REFRESH_COOKIE_SECURE=False,
    )

    with pytest.raises(ValidationError):
        Settings(**production_settings)
