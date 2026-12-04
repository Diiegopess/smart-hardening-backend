import uuid
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.activity import api as activity_api_module
from app.activity import handlers
from app.activity import service as activity_service
from app.activity.repository import ActivityRepository
from app.activity.schemas import ActivityLogCreate, ActivityLogResponse
from app.core.events.base import DomainEvent, EventMetadata




@pytest.mark.anyio
async def test_record_activity_log_is_idempotent_for_replayed_event_ids(monkeypatch):
    existing_log = SimpleNamespace(event_id="same-event-id")
    get_by_event_id = AsyncMock(return_value=existing_log)
    create = AsyncMock()
    monkeypatch.setattr(ActivityRepository, "get_by_event_id", get_by_event_id)
    monkeypatch.setattr(ActivityRepository, "create", create)

    result = await activity_service.record_activity_log(
        AsyncMock(),
        ActivityLogCreate(event_id="same-event-id", event_type="user.updated"),
    )

    assert result is existing_log
    get_by_event_id.assert_awaited_once_with("same-event-id")
    create.assert_not_awaited()


@pytest.mark.anyio
async def test_auth_activity_event_records_actor_uuid(monkeypatch):
    user_id = uuid.uuid4()
    record_activity_log = AsyncMock()
    monkeypatch.setattr(
        handlers.activity_service, "record_activity_log", record_activity_log
    )
    event = DomainEvent(
        event_type="auth.logout",
        metadata=EventMetadata(actor_id=str(user_id)),
        payload={"user_id": str(user_id)},
    )

    await handlers.handle_activity_event(event, AsyncMock())

    activity_entry = record_activity_log.await_args.args[1]
    assert activity_entry.user_id == user_id



