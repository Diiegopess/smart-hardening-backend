import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user_id
from app.core.security import verify_password
from app.main import app
from tests.support.factories.user_factory import UserFactory


@pytest.mark.integration
@pytest.mark.anyio
async def test_authenticated_passwordless_user_can_set_password_once(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    user = await UserFactory.create_user(
        db_session,
        email="google.password.setup@example.com",
        credential_overrides={"password_hash": None},
    )
    previous_user_id = app.dependency_overrides.get(get_current_user_id)
    app.dependency_overrides[get_current_user_id] = lambda: user.id

    try:
        response = await async_client.post(
            "/api/v1/auth/set-password",
            json={"password": "New-google-password-123"},
        )
        duplicate_response = await async_client.post(
            "/api/v1/auth/set-password",
            json={"password": "Another-google-password-123"},
        )
    finally:
        if previous_user_id is None:
            app.dependency_overrides.pop(get_current_user_id, None)
        else:
            app.dependency_overrides[get_current_user_id] = previous_user_id

    await db_session.refresh(user.credentials)
    assert response.status_code == 200, response.text
    assert user.credentials.password_hash is not None
    assert verify_password(
        "New-google-password-123",
        user.credentials.password_hash,
    )
    assert response.json()["message"] == "La contraseña quedó configurada correctamente."
    assert duplicate_response.status_code == 409
    assert duplicate_response.json()["error"]["code"] == "PASSWORD_ALREADY_CONFIGURED"
