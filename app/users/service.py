"""
Módulo de Servicios para el Dominio de Usuarios y RBAC.

Contiene las operaciones de base de datos y reglas de negocio
para perfiles de usuario (tabla 'users') y gestión de roles.
"""

import uuid
from typing import Sequence
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.events.base import DomainEvent, EventMetadata
from app.core.events.interfaces import IEventPublisher
from app.infrastructure.email.factory import get_email_service
from app.infrastructure.email.templates.user_approved import (
    build_user_approved_email,
)
from app.users.exceptions import (
    LastActiveAdministratorError,
    ProtectedSystemRoleError,
    RoleNotFoundError,
    UserNotFoundError,
    UserApprovalStateError,
    UserAlreadyExistsError,
)
from app.users.constants import (
    PROTECTED_SYSTEM_ROLE,
    USER_APPROVAL_APPROVED,
    USER_APPROVAL_PENDING,
)
from app.users.models import Role, User
from app.users.repository import UserRepository
from app.users.schemas import UserProfileCreate, UserUpdate, UserUpdateAdmin


# ==============================================================================
# 1. CONSULTAS DE LECTURA (Usando UserRepository)
# ==============================================================================

async def get_by_id(db: AsyncSession, user_id: uuid.UUID) -> User | None:
    """Busca un usuario por su UUID primario cargando roles y permisos."""
    repo = UserRepository(db)
    return await repo.get_by_id(user_id=user_id)


async def get_by_id_or_fail(db: AsyncSession, user_id: uuid.UUID) -> User:
    """Busca un usuario por UUID. Si no existe, lanza UserNotFoundError."""
    user = await get_by_id(db, user_id=user_id)
    if not user:
        raise UserNotFoundError()
    return user


async def get_by_email(db: AsyncSession, email: str) -> User | None:
    """Busca un usuario por su correo electrónico con roles y permisos."""
    repo = UserRepository(db)
    return await repo.get_by_email(email=email)


async def get_multi(
    db: AsyncSession,
    skip: int = 0,
    limit: int = 100,
    include_superadmins: bool = False,
) -> Sequence[User]:
    """Retorna una lista paginada de usuarios con sus roles y permisos."""
    repo = UserRepository(db)
    return await repo.get_multi(
        skip=skip,
        limit=limit,
        include_superadmins=include_superadmins,
    )


async def get_multi_by_ids(
    db: AsyncSession, user_ids: Sequence[str | uuid.UUID]
) -> Sequence[User]:
    """Retorna los usuarios existentes para una lista de UUIDs o strings de UUID."""
    if not user_ids:
        return []
    repo = UserRepository(db)
    parsed_ids = [
        uid if isinstance(uid, uuid.UUID) else uuid.UUID(str(uid))
        for uid in user_ids
    ]
    return await repo.get_by_ids(parsed_ids)


async def _get_requested_roles_or_fail(
    repo: UserRepository,
    role_names: list[str],
) -> Sequence[Role]:
    roles = await repo.get_roles_by_names(role_names)
    found_names = {role.name for role in roles}
    missing_names = set(role_names) - found_names
    if missing_names:
        raise RoleNotFoundError(
            message=f"Roles no encontrados: {', '.join(sorted(missing_names))}."
        )
    return roles


async def _count_active_administrators(
    db: AsyncSession,
    *,
    excluding_user_id: uuid.UUID | None = None,
) -> int:
    statement = (
        select(func.count(func.distinct(User.id)))
        .select_from(User)
        .outerjoin(User.roles)
        .where(
            User.is_active.is_(True),
            or_(User.is_superuser.is_(True), Role.name == "ADMIN"),
        )
    )
    if excluding_user_id is not None:
        statement = statement.where(User.id != excluding_user_id)
    return int(await db.scalar(statement) or 0)


# ==============================================================================
# PROVISIONING OF SELF-REGISTERED PROFILES
# ==============================================================================

async def create_profile(db: AsyncSession, profile_in: UserProfileCreate) -> User:
    """Create an internal profile for a self-registered account."""
    repo = UserRepository(db)
    if await repo.get_by_email(email=profile_in.email):
        raise UserAlreadyExistsError()

    db_user = User(
        id=profile_in.id,
        email=profile_in.email,
        full_name=profile_in.full_name,
        is_active=profile_in.is_active,
        approval_status=profile_in.approval_status,
        is_superuser=profile_in.is_superuser,
    )
    if profile_in.role_names:
        db_user.roles = list(
            await _get_requested_roles_or_fail(repo, profile_in.role_names)
        )

    db.add(db_user)
    await db.flush()
    await db.refresh(db_user)
    return await get_by_id_or_fail(db, db_user.id)


# ==============================================================================
# 2. ACTUALIZACIÓN DE PERFILES Y GESTIÓN DE ROLES
# ==============================================================================

# Modificación en update_user
async def update_user(
    db: AsyncSession,
    user_id: uuid.UUID,
    user_in: UserUpdate | UserUpdateAdmin,
    metadata: EventMetadata | None = None,
    publisher: IEventPublisher | None = None,
) -> User:
    repo = UserRepository(db)
    db_user = await get_by_id_or_fail(db, user_id)

    update_data = user_in.model_dump(exclude_unset=True)
    if db_user.is_superuser or any(
        role.name == PROTECTED_SYSTEM_ROLE for role in db_user.roles
    ):
        raise ProtectedSystemRoleError(
            "La cuenta de superadministrador está protegida y no puede modificarse."
        )
    if (
        "is_superuser" in update_data
        and update_data["is_superuser"] != db_user.is_superuser
    ):
        raise ProtectedSystemRoleError(
            "El estado de superadministrador está reservado al bootstrap del sistema."
        )
    if (
        update_data.get("is_active") is True
        and db_user.approval_status == USER_APPROVAL_PENDING
    ):
        raise UserApprovalStateError(
            "La cuenta debe aprobarse antes de activarla."
        )
    is_active_admin = db_user.is_superuser or any(
        role.name == "ADMIN" for role in db_user.roles
    )
    will_remain_active_admin = (
        update_data.get("is_active", db_user.is_active)
        and (
            update_data.get("is_superuser", db_user.is_superuser)
            or any(role.name == "ADMIN" for role in db_user.roles)
        )
    )
    if is_active_admin and not will_remain_active_admin:
        other_active_admins = await _count_active_administrators(
            db, excluding_user_id=db_user.id
        )
        if other_active_admins == 0:
            raise LastActiveAdministratorError()

    if user_in.email and user_in.email != db_user.email:
        existing_email = await repo.get_by_email(email=user_in.email)
        if existing_email:
            raise UserAlreadyExistsError()
        if db_user.credentials:
            db_user.credentials.email = user_in.email

    for field, value in update_data.items():
        setattr(db_user, field, value)

    if "is_active" in update_data and db_user.credentials:
        db_user.credentials.is_active = bool(update_data["is_active"])

    db.add(db_user)
    await db.flush()
    await db.refresh(db_user)
    updated_user = db_user
    await db.commit()

    # Publicar evento para auditoría si se proveyó el publisher
    if publisher and metadata:
        event = DomainEvent(
            event_type="user.updated",
            metadata=metadata,
            payload={
                "user_id": str(updated_user.id),
                "updated_fields": list(update_data.keys()),
            },
        )
        await publisher.publish(stream_or_topic=settings.AUTH_STREAM_NAME, event=event)

    return await get_by_id_or_fail(db, updated_user.id)


async def approve_user(
    db: AsyncSession,
    user_id: uuid.UUID,
    metadata: EventMetadata,
    publisher: IEventPublisher,
) -> User:
    user = await get_by_id_or_fail(db, user_id)
    if user.is_superuser or any(
        role.name == PROTECTED_SYSTEM_ROLE for role in user.roles
    ):
        raise ProtectedSystemRoleError(
            "La cuenta de superadministrador está protegida y no puede modificarse."
        )
    if user.approval_status != USER_APPROVAL_PENDING:
        raise UserApprovalStateError("El usuario no tiene una solicitud pendiente.")

    user.approval_status = USER_APPROVAL_APPROVED
    user.is_active = True
    if user.credentials:
        user.credentials.is_active = True
    await db.commit()

    await get_email_service().send(
        build_user_approved_email(email=user.email, full_name=user.full_name)
    )

    event = DomainEvent(
        event_type="user.updated",
        metadata=metadata,
        payload={
            "user_id": str(user.id),
            "updated_fields": ["approval_status", "is_active"],
        },
    )
    await publisher.publish(stream_or_topic=settings.AUTH_STREAM_NAME, event=event)
    return await get_by_id_or_fail(db, user.id)


async def reject_user(
    db: AsyncSession,
    user_id: uuid.UUID,
    metadata: EventMetadata,
    publisher: IEventPublisher,
) -> None:
    user = await get_by_id_or_fail(db, user_id)
    if user.is_superuser or any(
        role.name == PROTECTED_SYSTEM_ROLE for role in user.roles
    ):
        raise ProtectedSystemRoleError(
            "La cuenta de superadministrador está protegida y no puede modificarse."
        )
    if user.approval_status != USER_APPROVAL_PENDING:
        raise UserApprovalStateError("Solo se pueden retirar solicitudes pendientes.")

    rejected_user_email = user.email
    await db.delete(user)
    await db.commit()

    event = DomainEvent(
        event_type="user.rejected",
        metadata=metadata,
        payload={
            "user_id": str(user_id),
            "email": rejected_user_email,
        },
    )
    await publisher.publish(stream_or_topic=settings.AUTH_STREAM_NAME, event=event)


# Modificación en assign_roles_to_user
async def assign_roles_to_user(
    db: AsyncSession,
    user_id: uuid.UUID,
    role_names: list[str],
    metadata: EventMetadata | None = None,
    publisher: IEventPublisher | None = None,
) -> User:
    repo = UserRepository(db)
    db_user = await get_by_id_or_fail(db, user_id)
    if any(name.upper() == PROTECTED_SYSTEM_ROLE for name in role_names):
        raise ProtectedSystemRoleError()
    if db_user.is_superuser or any(
        role.name == PROTECTED_SYSTEM_ROLE for role in db_user.roles
    ):
        raise ProtectedSystemRoleError(
            "La cuenta de superadministrador está protegida y no puede modificarse."
        )
    roles = await _get_requested_roles_or_fail(repo, role_names)
    remains_admin = db_user.is_superuser or any(role.name == "ADMIN" for role in roles)
    currently_admin = db_user.is_superuser or any(
        role.name == "ADMIN" for role in db_user.roles
    )
    if db_user.is_active and currently_admin and not remains_admin:
        other_active_admins = await _count_active_administrators(
            db, excluding_user_id=db_user.id
        )
        if other_active_admins == 0:
            raise LastActiveAdministratorError()

    await repo.assign_roles_to_user(user=db_user, roles=list(roles))
    await db.commit()

    # Publicar el evento únicamente después de confirmar la asociación en la BD.
    if publisher and metadata:
        event = DomainEvent(
            event_type="user.roles_assigned",
            metadata=metadata,
            payload={
                "user_id": str(user_id),
                "assigned_roles": role_names,
            },
        )
        await publisher.publish(stream_or_topic=settings.AUTH_STREAM_NAME, event=event)

    return await get_by_id_or_fail(db, user_id) 


async def list_roles(db: AsyncSession) -> Sequence[Role]:
    """Retorna todo el catálogo de roles disponibles."""
    repo = UserRepository(db)
    return await repo.list_all_roles()