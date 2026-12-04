"""
API Pública del Módulo de Autenticación.

Punto único de contacto interno para otros módulos del backend.
"""

import uuid
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import (
    get_current_user,
    get_current_user_id,
    require_permission,  # <-- Corregido a snake_case
)
from app.auth.repository import AuthRepository

# Re-exportamos las dependencias HTTP de autenticación para uso de otros módulos
__all__ = [
    "AuthAPI",
    "get_current_user_id",
    "get_current_user",
    "require_permission",
]


class AuthAPI:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.repo = AuthRepository(db)

    async def credential_exists(self, email: str) -> bool:
        """Verifica si ya existe un registro de credenciales."""
        cred = await self.repo.get_by_email(email)
        return cred is not None

    async def is_credential_active(self, user_id: uuid.UUID) -> bool:
        """Verifica si las credenciales de un usuario están activas."""
        cred = await self.repo.get_by_id(user_id)
        return bool(cred and cred.is_active)

    async def get_credential_id_by_email(self, email: str) -> uuid.UUID | None:
        """Obtiene el ID de la credencial asociada al email sin expone el modelo ORM."""
        cred = await self.repo.get_by_email(email)
        return cred.id if cred else None