import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.exceptions import AppException
from app.core.handlers import register_exception_handlers


@pytest.fixture
def exception_client():
    test_app = FastAPI()
    register_exception_handlers(test_app)

    @test_app.get("/controlled-error")
    async def controlled_error():
        raise AppException(
            message="Conflict",
            status_code=409,
            error_code="CONFLICT",
            details={"resource": "device"},
        )

    @test_app.get("/invalid-query")
    async def invalid_query(count: int):
        return {"count": count}

    @test_app.get("/unexpected-error")
    async def unexpected_error():
        raise RuntimeError("internal detail must not reach the client")

    with TestClient(test_app, raise_server_exceptions=False) as client:
        yield client


@pytest.mark.unit
def test_app_exception_uses_standard_error_response(exception_client):
    response = exception_client.get("/controlled-error")

    assert response.status_code == 409
    assert response.json() == {
        "success": False,
        "error": {
            "code": "CONFLICT",
            "message": "Conflict",
            "details": {"resource": "device"},
        },
    }


@pytest.mark.unit
def test_validation_error_returns_standardized_422(exception_client):
    response = exception_client.get("/invalid-query", params={"count": "not-an-int"})

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"
    assert response.json()["error"]["details"][0]["field"] == "query.count"


@pytest.mark.unit
def test_unexpected_error_does_not_leak_internal_details(exception_client):
    response = exception_client.get("/unexpected-error")

    assert response.status_code == 500
    assert response.json() == {
        "success": False,
        "error": {
            "code": "INTERNAL_SERVER_ERROR",
            "message": "Ha ocurrido un error inesperado en el servidor.",
            "details": None,
        },
    }
    assert "internal detail" not in response.text
