"""
API Pública del Módulo de Usuarios.

Punto único de contacto interno para otros módulos del sistema.
"""

import uuid
from typing import Optional, Sequence
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.rbac.context import AuthenticatedUser
from app.users import service as user_service
from app.users.constants import USER_APPROVAL_APPROVED
from app.users.repository import UserRepository
from app.users.schemas import UserProfileCreate, UserResponse


class UsersAPI:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.repo = UserRepository(db)

    async def get_authenticated_user_context(
        self, user_id: uuid.UUID
    ) -> Optional[AuthenticatedUser]:
        """
        Fachada pública: entrega el contexto de identidad y permisos desacoplado del modelo ORM.
        """
        user = await self.repo.get_by_id(user_id)
        if (
            not user
            or not user.is_active
            or user.approval_status != USER_APPROVAL_APPROVED
        ):
            return None

        permissions = {
            perm.code
            for role in user.roles
            for perm in role.permissions
        }

        return AuthenticatedUser(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            is_active=user.is_active,
            is_superuser=user.is_superuser,
            permissions=permissions,
        )

    async def get_user_by_id(self, user_id: uuid.UUID) -> Optional[UserResponse]:
        """Obtiene el DTO del usuario por su UUID."""
        user = await self.repo.get_by_id(user_id)
        return UserResponse.model_validate(user) if user else None

    async def get_user_by_email(self, email: str) -> Optional[UserResponse]:
        """Busca un usuario por su email retornando un DTO."""
        user = await self.repo.get_by_email(email)
        return UserResponse.model_validate(user) if user else None

    async def is_user_active(self, user_id: uuid.UUID) -> bool:
        """Verifica si el usuario existe y está habilitado."""
        user = await self.repo.get_by_id(user_id)
        return bool(
            user
            and user.is_active
            and user.approval_status == USER_APPROVAL_APPROVED
        )

    async def validate_active_users(self, user_ids: Sequence[uuid.UUID | str]) -> bool:
        """Valida que todos los IDs correspondan a usuarios existentes y activos."""
        if not user_ids:
            return True

        parsed_ids = [
            uid if isinstance(uid, uuid.UUID) else uuid.UUID(str(uid))
            for uid in user_ids
        ]
        users = await self.repo.get_by_ids(parsed_ids)
        active_ids = {u.id for u in users if u.is_active}
        return set(parsed_ids) == active_ids

    async def user_has_role(self, user_id: uuid.UUID, role_name: str) -> bool:
        """Verifica si el usuario tiene asignado un rol específico."""
        user = await self.repo.get_by_id(user_id)
        if not user:
            return False
        return any(role.name == role_name for role in user.roles)

    async def create_profile(
        self,
        user_id: uuid.UUID,
        email: str,
        full_name: str | None = None,
        is_active: bool = True,
        approval_status: str = USER_APPROVAL_APPROVED,
        is_superuser: bool = False,
        role_names: list[str] | None = None,
    ) -> UserResponse:
        """Provision a profile for internal account-registration workflows."""
        profile = UserProfileCreate(
            id=user_id,
            email=email,
            full_name=full_name,
            is_active=is_active,
            approval_status=approval_status,
            is_superuser=is_superuser,
            role_names=role_names or [],
        )
        user = await user_service.create_profile(self.db, profile)
        return UserResponse.model_validate(user)
