import pytest
from httpx import AsyncClient


@pytest.mark.integration
@pytest.mark.anyio
async def test_users_api_does_not_expose_manual_creation(
    async_client: AsyncClient,
):
    response = await async_client.post(
        "/api/v1/users/",
        json={"email": "manual.user@example.com", "role_names": ["USER"]},
    )

    assert response.status_code == 405
