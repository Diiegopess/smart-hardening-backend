"""
Módulo de Routers HTTP para el Dominio de Usuarios y RBAC.
"""

import uuid
from typing import Any
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events.base import EventMetadata
from app.core.events.interfaces import IEventPublisher
from app.core.rbac.context import AuthenticatedUser
from app.infrastructure.brokers.factory import get_event_publisher
from app.infrastructure.db.database import get_db
from app.users.dependencies import (
    get_current_user_entity,
    get_user_service,
    require_user_permission,
)
from app.users.models import User
from app.users.permissions import UserPermission
from app.users.schemas import (
    RoleAssignSchema,
    RoleResponse,
    UserResponse,
    UserUpdate,
    UserUpdateAdmin,
)

router = APIRouter(prefix="/users", tags=["Users"])


def _build_metadata(request: Request, current_user: Any) -> EventMetadata:
    return EventMetadata(
        actor_id=str(current_user.id),
        actor_email=current_user.email,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )


# --- 1. CONSULTAR MI PROPIO PERFIL ---
@router.get(
    "/me",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Obtener perfil actual",
)
async def read_current_user(
    current_user: Any = Depends(get_current_user_entity),
) -> Any:
    return current_user


# --- 2. ACTUALIZAR MI PROPIO PERFIL ---
@router.patch("/me", response_model=UserResponse)
async def update_current_user(
    request: Request,
    user_in: UserUpdate,
    current_user: Any = Depends(get_current_user_entity),
    publisher: IEventPublisher = Depends(get_event_publisher),
    db: AsyncSession = Depends(get_db),
    service: Any = Depends(get_user_service),
) -> Any:
    metadata = EventMetadata(
        actor_id=str(current_user.id),
        actor_email=current_user.email,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    return await service.update_user(
        db=db, user_id=current_user.id, user_in=user_in, metadata=metadata, publisher=publisher
    )


# --- 3. LISTAR USUARIOS ---
@router.get(
    "/",
    response_model=list[UserResponse],
    status_code=status.HTTP_200_OK,
    summary="Listar usuarios",
)
async def list_users(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    current_user: AuthenticatedUser = Depends(require_user_permission(UserPermission.READ)),
    db: AsyncSession = Depends(get_db),
    service: Any = Depends(get_user_service),
) -> Any:
    return await service.get_multi(
        db=db,
        skip=skip,
        limit=limit,
        include_superadmins=current_user.is_superuser,
    )


# --- 4. ACTUALIZAR USUARIO ---
@router.patch("/{user_id}", response_model=UserResponse)
async def admin_update_user(
    request: Request,
    user_id: uuid.UUID,
    user_in: UserUpdateAdmin,
    current_user_auth: AuthenticatedUser = Depends(require_user_permission(UserPermission.UPDATE)),
    current_user: Any = Depends(get_current_user_entity),
    publisher: IEventPublisher = Depends(get_event_publisher),
    db: AsyncSession = Depends(get_db),
    service: Any = Depends(get_user_service),
) -> Any:
    if user_in.is_superuser is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="El estado de superadministrador está reservado al bootstrap del sistema.",
        )
    metadata = EventMetadata(
        actor_id=str(current_user.id),
        actor_email=current_user.email,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    return await service.update_user(
        db=db, user_id=user_id, user_in=user_in, metadata=metadata, publisher=publisher
    )


@router.post(
    "/{user_id}/approve",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Aprobar la solicitud de un usuario",
)
async def approve_user(
    request: Request,
    user_id: uuid.UUID,
    current_user_auth: AuthenticatedUser = Depends(require_user_permission(UserPermission.UPDATE)),
    current_user: Any = Depends(get_current_user_entity),
    publisher: IEventPublisher = Depends(get_event_publisher),
    db: AsyncSession = Depends(get_db),
    service: Any = Depends(get_user_service),
) -> Any:
    return await service.approve_user(
        db=db,
        user_id=user_id,
        metadata=_build_metadata(request, current_user),
        publisher=publisher,
    )


@router.post(
    "/{user_id}/reject",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Retirar una solicitud de usuario pendiente",
)
async def reject_user(
    request: Request,
    user_id: uuid.UUID,
    current_user_auth: AuthenticatedUser = Depends(require_user_permission(UserPermission.UPDATE)),
    current_user: Any = Depends(get_current_user_entity),
    publisher: IEventPublisher = Depends(get_event_publisher),
    db: AsyncSession = Depends(get_db),
    service: Any = Depends(get_user_service),
) -> None:
    await service.reject_user(
        db=db,
        user_id=user_id,
        metadata=_build_metadata(request, current_user),
        publisher=publisher,
    )


# --- 5. ASIGNAR ROLES A USUARIO ---
@router.post("/{user_id}/roles", response_model=UserResponse)
async def assign_user_roles(
    request: Request,
    user_id: uuid.UUID,
    payload: RoleAssignSchema,
    current_user_auth: AuthenticatedUser = Depends(require_user_permission(UserPermission.ASSIGN_ROLE)),
    current_user: User = Depends(get_current_user_entity),
    publisher: IEventPublisher = Depends(get_event_publisher),
    db: AsyncSession = Depends(get_db),
    service: Any = Depends(get_user_service),
) -> Any:
    metadata = EventMetadata(
        actor_id=str(current_user.id),
        actor_email=current_user.email,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    return await service.assign_roles_to_user(
        db=db, user_id=user_id, role_names=payload.role_names, metadata=metadata, publisher=publisher
    )


# --- 6. LISTAR CATÁLOGO DE ROLES ---
@router.get(
    "/roles/catalog",
    response_model=list[RoleResponse],
    status_code=status.HTTP_200_OK,
    summary="Listar catálogo de roles y permisos",
)
async def list_roles_catalog(
    current_user: AuthenticatedUser = Depends(require_user_permission(UserPermission.READ)),
    db: AsyncSession = Depends(get_db),
    service: Any = Depends(get_user_service),
) -> Any:
    return await service.list_roles(db=db)