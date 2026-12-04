"""
Controlador HTTP para el Dominio de Clientes.
"""

import uuid
from typing import Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.clients.api import ClientsAPI
from app.clients.dependencies import (
    get_client_service,
    get_clients_api,
    require_client_permission,
)
from app.clients.permissions import ClientPermission
from app.clients.schemas import (
    ClientCreate,
    ClientResponse,
    ClientUpdate,
    TechnicianAssignmentSchema,
)
from app.core.events.base import EventMetadata
from app.core.rbac.context import AuthenticatedUser

router = APIRouter(prefix="/clients", tags=["Clients"])
_CLIENT_ADMIN_PERMISSIONS = {
    ClientPermission.CREATE.value,
    ClientPermission.UPDATE.value,
    ClientPermission.DELETE.value,
    ClientPermission.ASSIGN_TECHNICIAN.value,
}


def _can_list_all_clients(current_user: AuthenticatedUser) -> bool:
    return current_user.is_superuser or bool(
        current_user.permissions & _CLIENT_ADMIN_PERMISSIONS
    )


def _extract_metadata(request: Request, user: AuthenticatedUser) -> EventMetadata:
    return EventMetadata(
        actor_id=str(user.id),
        actor_email=user.email,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )


@router.post(
    "",
    response_model=ClientResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Registrar un nuevo cliente",
)
async def create_client(
    payload: ClientCreate,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_client_permission(ClientPermission.CREATE)),
    service: Any = Depends(get_client_service),
):
    metadata = _extract_metadata(request, current_user)
    return await service.create_client(data=payload, metadata=metadata)


@router.get(
    "",
    response_model=list[ClientResponse],
    summary="Listar clientes con paginación",
)
async def list_clients(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    is_active: Optional[bool] = Query(None),
    current_user: AuthenticatedUser = Depends(require_client_permission(ClientPermission.READ)),
    service: Any = Depends(get_client_service),
    clients_api: ClientsAPI = Depends(get_clients_api),
):
    assigned_client_ids = (
        None
        if _can_list_all_clients(current_user)
        else await clients_api.get_client_ids_for_technician(current_user.id)
    )
    return await service.get_multi(
        skip=skip,
        limit=limit,
        is_active=is_active,
        assigned_client_ids=assigned_client_ids,
    )


@router.get(
    "/{client_id}",
    response_model=ClientResponse,
    summary="Obtener detalle de un cliente por ID",
)
async def get_client(
    client_id: uuid.UUID,
    current_user: AuthenticatedUser = Depends(require_client_permission(ClientPermission.READ)),
    service: Any = Depends(get_client_service),
    clients_api: ClientsAPI = Depends(get_clients_api),
):
    if not _can_list_all_clients(current_user) and not await clients_api.is_technician_assigned(
        client_id=client_id,
        user_id=current_user.id,
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Cliente no encontrado.",
        )
    return await service.get_by_id_or_fail(client_id)


@router.patch(
    "/{client_id}",
    response_model=ClientResponse,
    summary="Actualizar información de un cliente",
)
async def update_client(
    client_id: uuid.UUID,
    payload: ClientUpdate,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_client_permission(ClientPermission.UPDATE)),
    service: Any = Depends(get_client_service),
):
    metadata = _extract_metadata(request, current_user)
    return await service.update_client(client_id=client_id, data=payload, metadata=metadata)


@router.post(
    "/{client_id}/technicians",
    response_model=ClientResponse,
    summary="Asignar técnicos/usuarios a un cliente",
)
async def assign_technicians(
    client_id: uuid.UUID,
    payload: TechnicianAssignmentSchema,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_client_permission(ClientPermission.ASSIGN_TECHNICIAN)),
    service: Any = Depends(get_client_service),
):
    metadata = _extract_metadata(request, current_user)
    return await service.assign_technicians(
        client_id=client_id,
        technician_ids=payload.technician_ids,
        metadata=metadata,
    )


@router.delete(
    "/{client_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Eliminar un cliente",
)
async def delete_client(
    client_id: uuid.UUID,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_client_permission(ClientPermission.DELETE)),
    service: Any = Depends(get_client_service),
):
    metadata = _extract_metadata(request, current_user)
    await service.delete_client(client_id=client_id, metadata=metadata)