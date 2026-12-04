import uuid
from datetime import datetime, timezone

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.activity.models import ActivityLog
from app.auth.dependencies import get_current_user
from app.core.rbac.context import AuthenticatedUser
from app.main import app


@pytest.mark.anyio
async def test_activity_api_does_not_expose_secrets_saved_in_existing_logs(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    log = ActivityLog(
        event_id=f"legacy-{uuid.uuid4()}",
        event_type="user.created_by_admin",
        ip_address="unknown",
        user_agent="unknown",
        payload={
            "password_hash": "$argon2id$historical-hash",
            "email": "user@example.com",
        },
        created_at=datetime.now(timezone.utc),
    )
    db_session.add(log)
    await db_session.flush()
    previous_user = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=uuid.uuid4(),
        email="auditor@example.com",
        permissions={"activity:read"},
    )

    try:
        response = await async_client.get("/api/v1/activity")
        export_response = await async_client.get("/api/v1/activity/export")
    finally:
        if previous_user is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous_user

    assert response.status_code == 200
    returned_log = next(
        item for item in response.json() if item["event_id"] == log.event_id
    )
    assert returned_log["payload"] == {
        "password_hash": "[REDACTED]",
        "email": "user@example.com",
    }

    assert export_response.status_code == 200
    assert export_response.headers["content-type"].startswith("text/csv")
    assert "[REDACTED]" in export_response.text
    assert "$argon2id$historical-hash" not in export_response.text
