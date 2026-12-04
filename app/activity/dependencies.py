from collections.abc import Callable

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.activity.api import ActivityAPI
from app.activity.permissions import ActivityPermission
from app.auth.api import require_permission
from app.core.rbac.context import AuthenticatedUser
from app.infrastructure.db.database import get_db


def require_activity_permission(
    permission: ActivityPermission,
) -> Callable[..., AuthenticatedUser]:
    return require_permission(permission.value)


def get_activity_api(db: AsyncSession = Depends(get_db)) -> ActivityAPI:
    return ActivityAPI(db=db)
