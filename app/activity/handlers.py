import logging
import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.activity.schemas import ActivityLogCreate, sanitize_activity_payload
from app.core.events.base import DomainEvent
from app.activity import service as activity_service

logger = logging.getLogger(__name__)


async def handle_activity_event(event: DomainEvent, db: AsyncSession) -> None:
    actor_id = event.metadata.actor_id
    try:
        user_id = uuid.UUID(actor_id) if actor_id else None
    except ValueError:
        logger.warning(
            "Activity event %s has a non-UUID actor id; recording it without user_id.",
            event.event_id,
        )
        user_id = None

    entry = ActivityLogCreate(
        event_id=event.event_id,
        event_type=event.event_type,
        user_id=user_id,
        ip_address=event.metadata.ip_address,
        user_agent=event.metadata.user_agent,
        payload=sanitize_activity_payload(event.payload),
    )
    await activity_service.record_activity_log(db, entry)
