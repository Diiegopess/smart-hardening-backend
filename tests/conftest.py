# tests/conftest.py

from pathlib import Path
from typing import Callable
from uuid import UUID

import pytest
from alembic import command
from alembic.config import Config
from httpx import ASGITransport, AsyncClient
from fastapi.testclient import TestClient
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.config import settings
from app.core.security import create_access_token
from app.infrastructure.db.database import get_db
from app.main import app

JwtTokenFactory = Callable[[UUID, str, UUID | None], str]


@pytest.fixture(scope="session", autouse=True)
def migrated_test_database():
    """Aplica Alembic al inicio de pytest solo en la base aislada de tests."""
    database_url = make_url(settings.DATABASE_URL)
    if (
        database_url.database != "smart_hardening_test_db"
        or database_url.host not in {"localhost", "127.0.0.1", "::1"}
        or database_url.port != 5433
    ):
        raise RuntimeError(
            "Las pruebas requieren localhost:5433/smart_hardening_test_db; "
            "se rechaza ejecutar migraciones sobre otra base de datos."
        )

    alembic_config = Config(
        str(Path(__file__).resolve().parents[1] / "alembic.ini")
    )
    command.upgrade(alembic_config, "head")


@pytest.fixture
def client():
    """Cliente HTTP sin lifespan; los tests de ciclo de vida lo ejercitan aparte."""
    test_client = TestClient(app, raise_server_exceptions=False)
    yield test_client
    test_client.close()


# NullPool evita que asyncpg mantenga sockets abiertos entre loops distintos en Windows
test_async_engine = create_async_engine(
    settings.DATABASE_URL,
    echo=False,
    future=True,
    poolclass=NullPool,
)


@pytest.fixture(scope="session")
def anyio_backend():
    return "asyncio"


@pytest.fixture
async def db_session(migrated_test_database):
    """Entrega una AsyncSession aislada por test con rollback garantizado."""
    async with test_async_engine.connect() as connection:
        transaction = await connection.begin()
        async_session = AsyncSession(
            bind=connection,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        )

        try:
            yield async_session
        finally:
            try:
                await async_session.close()
            finally:
                if transaction.is_active:
                    await transaction.rollback()


@pytest.fixture
async def async_client(db_session: AsyncSession):
    """Cliente HTTP asíncrono con inyección de sesión de BD compartida."""
    previous_override = app.dependency_overrides.get(get_db)

    async def _get_test_db():
        yield db_session

    app.dependency_overrides[get_db] = _get_test_db

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(
            transport=transport,
            base_url="http://testserver",
        ) as client:
            yield client
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(get_db, None)
        else:
            app.dependency_overrides[get_db] = previous_override


@pytest.fixture
def jwt_token_factory() -> JwtTokenFactory:
    """Crea JWTs válidos; autorización y permisos se resuelven desde la BD."""

    def create_token(
        user_id: UUID,
        role: str,
        client_id: UUID | None = None,
    ) -> str:
        claims = {"roles": [role], "role": role}
        if client_id is not None:
            claims["client_id"] = str(client_id)
        return create_access_token(user_id, extra_claims=claims)

    return create_token


@pytest.fixture
def admin_token(jwt_token_factory: JwtTokenFactory) -> Callable[[UUID], str]:
    """Genera un JWT de prueba con el rol ADMIN para el usuario indicado."""
    return lambda user_id: jwt_token_factory(user_id, "ADMIN", None)


@pytest.fixture
def tecnico_token(
    jwt_token_factory: JwtTokenFactory,
) -> Callable[[UUID, UUID], str]:
    """Genera un JWT TECHNICIAN vinculado al UUID del cliente indicado."""
    return lambda user_id, client_id: jwt_token_factory(
        user_id, "TECHNICIAN", client_id
    )