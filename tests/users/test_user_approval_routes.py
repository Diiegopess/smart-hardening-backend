import uuid

import pytest
from httpx import AsyncClient


@pytest.mark.anyio
async def test_pending_queue_is_removed_but_rejection_route_is_protected(
    async_client: AsyncClient,
):
    pending_response = await async_client.get("/api/v1/users/pending")
    reject_response = await async_client.post(
        f"/api/v1/users/{uuid.uuid4()}/reject"
    )

    assert pending_response.status_code == 405
    assert reject_response.status_code == 401
