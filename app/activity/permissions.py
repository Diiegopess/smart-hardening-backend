from enum import Enum

from app.core.rbac.permissions import register_domain_permissions


class ActivityPermission(str, Enum):
    READ = "activity:read"


ACTIVITY_PERMISSION_DESCRIPTIONS = {
    ActivityPermission.READ: "Permite consultar el historial de actividad del sistema",
}

register_domain_permissions(ACTIVITY_PERMISSION_DESCRIPTIONS)
