import builtins

import pytest

from app.api.v1.api_router import api_router
from app.core.config import settings
from app.main import app


@pytest.mark.smoke
def test_health_endpoint_returns_service_contract(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "environment": settings.ENVIRONMENT,
        "version": "1.0.0",
    }


@pytest.mark.smoke
def test_v1_domain_routers_are_mounted(client):
    mounted_paths = {route.path for route in app.routes if hasattr(route, "path")}

    for route in api_router.routes:
        if hasattr(route, "path"):
            assert f"{settings.API_V1_STR}{route.path}" in mounted_paths


@pytest.mark.smoke
def test_openapi_is_exposed_at_configured_path(client):
    response = client.get(f"{settings.API_V1_STR}/openapi.json")

    assert response.status_code == 200
    assert "/health" in response.json()["paths"]


@pytest.mark.smoke
def test_users_seeder_is_imported_before_auth_seeder(monkeypatch):
    imported_seeders = []
    original_import = builtins.__import__

    def track_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name in {"app.users.seeder", "app.auth.seeder"}:
            imported_seeders.append(name)
        return original_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", track_import)
    import app.main as main

    main._register_domain_seeders()

    assert imported_seeders.index("app.users.seeder") < imported_seeders.index(
        "app.auth.seeder"
    )


@pytest.mark.smoke
def test_cors_allows_configured_origin_and_method(client):
    origin = settings.BACKEND_CORS_ORIGINS[0]
    response = client.options(
        "/health",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "GET",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == origin
    assert response.headers["access-control-allow-credentials"] == "true"


@pytest.mark.smoke
def test_cors_does_not_allow_unconfigured_origin(client):
    response = client.options(
        "/health",
        headers={
            "Origin": "https://untrusted.example",
            "Access-Control-Request-Method": "GET",
        },
    )

    assert "access-control-allow-origin" not in response.headers