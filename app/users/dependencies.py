"""
Módulo de Dependencias para el Dominio de Usuarios.
"""

from typing import Any

from fastapi import Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.api import get_current_user, require_permission
from app.core.rbac.context import AuthenticatedUser
from app.users.constants import USER_APPROVAL_APPROVED
from app.infrastructure.db.database import get_db
from app.users import service as user_service
from app.users.models import User
from app.users.permissions import UserPermission


def get_user_service() -> Any:
    return user_service


def require_user_permission(permission: UserPermission):
    """Dependency helper para validar permisos del dominio de usuarios."""
    return require_permission(permission.value)


async def get_current_user_entity(
    db: AsyncSession = Depends(get_db),
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> User:
    """
    Obtiene la entidad ORM interna 'User' a partir del usuario autenticado
    resuelto por Auth (uso exclusivo para endpoints/servicios internos de app.users).
    """
    user = await user_service.get_by_id_or_fail(db, user_id=current_user.id)
    if not user.is_active or user.approval_status != USER_APPROVAL_APPROVED:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="El perfil de usuario se encuentra inactivo o pendiente de aprobación.",
        )
    return user


async def get_current_superuser(
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> AuthenticatedUser:
    """Verifica privilegios de superusuario sobre el AuthenticatedUser provisto por Auth."""
    if not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No posee privilegios suficientes para realizar esta acción.",
        )
    return current_user