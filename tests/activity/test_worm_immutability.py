import uuid

import pytest
from sqlalchemy import delete, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.activity.models import ActivityLog


@pytest.mark.integration
@pytest.mark.anyio
async def test_activity_logs_reject_direct_update_and_delete(
    db_session: AsyncSession,
) -> None:
    log = ActivityLog(
        event_id=f"worm-{uuid.uuid4()}",
        event_type="security.audit",
        payload={"source": "test"},
    )
    db_session.add(log)
    await db_session.flush()

    with pytest.raises(DBAPIError):
        async with db_session.begin_nested():
            await db_session.execute(
                update(ActivityLog)
                .where(ActivityLog.id == log.id)
                .values(event_type="security.audit.modified")
            )

    with pytest.raises(DBAPIError):
        async with db_session.begin_nested():
            await db_session.execute(
                delete(ActivityLog).where(ActivityLog.id == log.id)
            )

    assert await db_session.get(ActivityLog, log.id) is not None
