import uuid
from datetime import datetime
from typing import Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.activity.models import ActivityLog
from app.activity.schemas import ActivityLogCreate


class ActivityRepository:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def get_by_event_id(self, event_id: str | None) -> ActivityLog | None:
        if event_id is None:
            return None
        result = await self.db.execute(
            select(ActivityLog).where(ActivityLog.event_id == event_id)
        )
        return result.scalar_one_or_none()

    async def create(self, log_in: ActivityLogCreate) -> ActivityLog:
        log = ActivityLog(**log_in.model_dump())
        self.db.add(log)
        await self.db.commit()
        await self.db.refresh(log)
        return log

    async def get_filtered_logs(
        self,
        skip: int = 0,
        limit: int = 50,
        event_type: str | None = None,
        user_id: uuid.UUID | None = None,
        from_date: datetime | None = None,
        to_date: datetime | None = None,
    ) -> Sequence[ActivityLog]:
        statement = select(ActivityLog)
        if event_type:
            statement = statement.where(ActivityLog.event_type == event_type)
        if user_id:
            statement = statement.where(ActivityLog.user_id == user_id)
        if from_date:
            statement = statement.where(ActivityLog.created_at >= from_date)
        if to_date:
            statement = statement.where(ActivityLog.created_at <= to_date)
        statement = (
            statement.order_by(ActivityLog.created_at.desc())
            .offset(skip)
            .limit(limit)
        )
        result = await self.db.execute(statement)
        return result.scalars().all()
