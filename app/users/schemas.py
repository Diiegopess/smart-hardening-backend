"""
Módulo de Esquemas Pydantic v2 para el Dominio de Usuarios y RBAC.
"""

import uuid
from datetime import datetime
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from app.users.constants import USER_APPROVAL_APPROVED

# --- ESQUEMAS PARA PERMISOS ---
class PermissionBase(BaseModel):
    code: str = Field(..., description="Código único del permiso (ej: users:read)")
    description: str = Field(..., description="Descripción funcional del permiso")


class PermissionResponse(PermissionBase):
    id: uuid.UUID

    model_config = ConfigDict(from_attributes=True)


# --- ESQUEMAS PARA ROLES ---
class RoleBase(BaseModel):
    name: str = Field(..., description="Nombre del rol (ej: ADMIN, AUDITOR)")
    description: str | None = Field(default=None, description="Descripción del rol")


class RoleResponse(RoleBase):
    id: uuid.UUID
    permissions: list[PermissionResponse] = []

    model_config = ConfigDict(from_attributes=True)


class RoleAssignSchema(BaseModel):
    role_names: list[str] = Field(
        ...,
        description="Lista de nombres de roles a asignar (reemplaza los existentes)",
        examples=[["ADMIN", "AUDITOR"]],
    )


# --- 1. ESQUEMA BASE (Atributos Compartidos) ---
class UserBase(BaseModel):
    email: EmailStr = Field(
        ...,
        description="Correo electrónico válido del usuario",
        examples=["usuario@ejemplo.com"],
    )
    full_name: str | None = Field(
        default=None,
        max_length=255,
        description="Nombre completo opcional del usuario",
    )
    is_active: bool = Field(
        default=True,
        description="Indica si el perfil se encuentra habilitado",
    )


class UserProfileCreate(BaseModel):
    """Internal profile provisioning for registration workflows."""

    id: uuid.UUID
    email: EmailStr
    full_name: str | None = Field(default=None, max_length=255)
    is_active: bool = True
    approval_status: str = USER_APPROVAL_APPROVED
    is_superuser: bool = False
    role_names: list[str] = Field(default_factory=list)


# --- 2. ESQUEMA PARA ACTUALIZACIÓN DE PERFIL (PATCH/PUT) ---
class UserUpdate(BaseModel):
    full_name: str | None = Field(default=None, max_length=255)
    email: EmailStr | None = Field(default=None)


# --- 3. ESQUEMA PARA ACTUALIZACIÓN ADMINISTRATIVA ---
class UserUpdateAdmin(UserUpdate):
    is_active: bool | None = Field(default=None)
    is_superuser: bool | None = Field(
        default=None,
        description="Permite otorgar o revocar permisos de superusuario",
    )


# --- 4. ESQUEMA DE RESPUESTA DE LA API ---
class UserResponse(UserBase):
    id: uuid.UUID
    approval_status: str
    is_superuser: bool
    has_password: bool
    roles: list[RoleResponse] = []
    assigned_client_ids: list[uuid.UUID] = []
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)