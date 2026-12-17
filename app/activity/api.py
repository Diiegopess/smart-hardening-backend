import uuid
from datetime import datetime
from typing import Sequence

from sqlalchemy.ext.asyncio import AsyncSession

from app.activity import service as activity_service
from app.activity.schemas import ActivityLogCreate, ActivityLogResponse


class ActivityAPI:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def record_activity_log(
        self, log_in: ActivityLogCreate
    ) -> ActivityLogResponse:
        result = await activity_service.record_activity_log(self.db, log_in)
        return ActivityLogResponse.model_validate(result)

    async def get_activity_logs(
        self,
        skip: int = 0,
        limit: int = 50,
        event_type: str | None = None,
        user_id: uuid.UUID | None = None,
        from_date: datetime | None = None,
        to_date: datetime | None = None,
    ) -> Sequence[ActivityLogResponse]:
        rows = await activity_service.get_activity_logs(
            self.db,
            skip=skip,
            limit=limit,
            event_type=event_type,
            user_id=user_id,
            from_date=from_date,
            to_date=to_date,
        )
        return [ActivityLogResponse.model_validate(row) for row in rows]
