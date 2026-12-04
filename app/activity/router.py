import uuid
import csv
import io
import json
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response

from app.activity.dependencies import (
    get_activity_api,
    require_activity_permission,
)
from app.activity.permissions import ActivityPermission
from app.activity.schemas import ActivityLogResponse, sanitize_activity_payload

router = APIRouter(prefix="/activity", tags=["Activity"])


@router.get(
    "",
    response_model=list[ActivityLogResponse],
    dependencies=[Depends(require_activity_permission(ActivityPermission.READ))],
)
async def list_activity_logs(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    event_type: str | None = Query(None),
    user_id: uuid.UUID | None = Query(None),
    from_date: datetime | None = Query(None),
    to_date: datetime | None = Query(None),
    activity_api: Any = Depends(get_activity_api),
) -> list[ActivityLogResponse]:
    return await activity_api.get_activity_logs(
        skip=skip,
        limit=limit,
        event_type=event_type,
        user_id=user_id,
        from_date=from_date,
        to_date=to_date,
    )


@router.get(
    "/export",
    dependencies=[Depends(require_activity_permission(ActivityPermission.READ))],
    summary="Exportar un extracto CSV de la bitácora WORM",
)
async def export_activity_logs(
    event_type: str | None = Query(None),
    user_id: uuid.UUID | None = Query(None),
    from_date: datetime | None = Query(None),
    to_date: datetime | None = Query(None),
    activity_api: Any = Depends(get_activity_api),
) -> Response:
    rows = await activity_api.get_activity_logs(
        skip=0,
        limit=10_000,
        event_type=event_type,
        user_id=user_id,
        from_date=from_date,
        to_date=to_date,
    )
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(
        ["id", "event_id", "event_type", "user_id", "ip_address", "user_agent", "created_at", "payload"]
    )
    for row in rows:
        writer.writerow(
            [
                row.id,
                row.event_id or "",
                row.event_type,
                row.user_id or "",
                row.ip_address or "",
                row.user_agent or "",
                row.created_at.isoformat(),
                json.dumps(
                    sanitize_activity_payload(row.payload),
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            ]
        )
    return Response(
        content=output.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="activity-logs.csv"'},
    )
