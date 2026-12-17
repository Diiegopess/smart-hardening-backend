"""
Controlador HTTP REST para Chasis Físicos FortiGate.
"""

import uuid
from typing import Any, Optional
from fastapi import APIRouter, Depends, Form, Query, Request, status

from app.core.events.base import EventMetadata
from app.core.rbac.context import AuthenticatedUser
from app.devices.dependencies import (
    get_assigned_device_client_ids,
    get_config_file_content,
    ConfigUpload,
    get_devices_api,
    get_device_service,
    require_device_permission,
    require_device_operation,
    validate_technician_device_access,
)
from app.devices.permissions import DevicePermission
from app.devices.schemas import (
    ConfigFileInspectionResponse,
    ConnectivityCheckResult,
    DeviceConfigRefreshResponse,
    DeviceConfigRegistrationResponse,
    DeviceCreate,
    DeviceResponse,
    DeviceTestConnectionRequest,
    DevicePartitionRead,
    DevicePartitionSyncResult,
    PartitionKind,
    DeviceUpdate,
)

router = APIRouter(prefix="/devices", tags=["Devices"])


def _extract_metadata(request: Request, user: AuthenticatedUser) -> EventMetadata:
    return EventMetadata(
        actor_id=str(user.id),
        actor_email=user.email,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )


@router.get(
    "/supported-versions",
    response_model=list[dict[str, str]],
    summary="Obtener versiones de FortiOS soportadas",
)
async def get_supported_fortios_versions():
    return [
        {"label": "FortiOS v7.4.x", "value": "7.4"},
        {"label": "FortiOS v7.2.x (Recomendado)", "value": "7.2"},
        {"label": "FortiOS v7.0.x", "value": "7.0"},
        {"label": "FortiOS v6.4.x", "value": "6.4"},
        {"label": "Entorno Mock / Pruebas", "value": "mock"},
    ]


@router.post(
    "/test-connection",
    response_model=ConnectivityCheckResult,
    summary="Probar conectividad y credenciales contra un FortiGate sin persistirlo",
    dependencies=[
        Depends(require_device_permission(DevicePermission.TEST_CONNECTION))
    ],
)
async def test_device_connection(
    payload: DeviceTestConnectionRequest,
    service: Any = Depends(get_device_service),
):
    return await service.test_connectivity(
        host=payload.host,
        port=payload.port,
        api_token=payload.api_token,
    )


@router.post(
    "/{device_id}/test-connection",
    response_model=ConnectivityCheckResult,
    summary="Probar conectividad de un dispositivo ya registrado",
    dependencies=[
        Depends(require_device_permission(DevicePermission.TEST_CONNECTION)),
        Depends(validate_technician_device_access),
        Depends(require_device_operation("device_connectivity")),
    ],
)
async def test_existing_device_connection(
    device_id: uuid.UUID,
    service: Any = Depends(get_device_service),
):
    return await service.test_existing_device_connectivity(device_id)


@router.get(
    "",
    response_model=list[DeviceResponse],
    summary="Listar dispositivos físicos registrados (Filtrable por cliente)",
)
async def list_devices(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    client_id: Optional[uuid.UUID] = Query(None, description="Filtrar por ID de cliente"),
    service: Any = Depends(get_device_service),
    assigned_client_ids: Optional[list[uuid.UUID]] = Depends(
        get_assigned_device_client_ids
    ),
):
    return await service.get_multi(
        skip=skip,
        limit=limit,
        client_id=client_id,
        assigned_client_ids=assigned_client_ids,
    )


@router.post(
    "",
    response_model=DeviceResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Registrar un nuevo chasis FortiGate",
)
async def create_device(
    payload: DeviceCreate,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_device_permission(DevicePermission.CREATE)),
    service: Any = Depends(get_device_service),
):
    metadata = _extract_metadata(request, current_user)
    return await service.create_device(
        data=payload,
        metadata=metadata,
        executed_by=current_user.id,
    )


@router.post(
    "/from-config",
    response_model=DeviceConfigRegistrationResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Registrar un dispositivo offline a partir de un backup .conf de FortiOS",
)
async def register_device_from_config(
    request: Request,
    upload: ConfigUpload = Depends(get_config_file_content),
    client_id: uuid.UUID = Form(..., description="Cliente propietario de las particiones detectadas"),
    name: Optional[str] = Form(
        None, max_length=150, description="Nombre del equipo (por defecto el hostname del archivo)"
    ),
    serial_number: Optional[str] = Form(
        None,
        max_length=32,
        description="Número de serie del equipo; obligatorio solo si el backup no lo incluye",
    ),
    current_user: AuthenticatedUser = Depends(require_device_permission(DevicePermission.CREATE)),
    service: Any = Depends(get_device_service),
):
    metadata = _extract_metadata(request, current_user)
    device, config_meta, initial_audits = await service.register_device_from_config(
        file_content=upload.content,
        client_id=client_id,
        name=name,
        metadata=metadata,
        executed_by=current_user.id,
        serial_number=serial_number,
        filename=upload.filename,
    )
    return DeviceConfigRegistrationResponse.model_validate(
        {
            **DeviceResponse.model_validate(device).model_dump(),
            "detected_model": config_meta.model,
            "detected_build": config_meta.build,
            "detected_partitions": [partition.name for partition in device.partitions],
            "initial_audits": [audit.model_dump() for audit in initial_audits],
        }
    )


@router.post(
    "/from-config/inspect",
    response_model=ConfigFileInspectionResponse,
    summary="Analizar un backup .conf antes de registrarlo (detecta serial, versión y VDOMs)",
)
async def inspect_config_file(
    upload: ConfigUpload = Depends(get_config_file_content),
    _: AuthenticatedUser = Depends(require_device_permission(DevicePermission.CREATE)),
    service: Any = Depends(get_device_service),
):
    return await service.inspect_config_file(upload.content, upload.filename)


@router.post(
    "/{device_id}/refresh-config",
    response_model=DeviceConfigRefreshResponse,
    summary="Actualizar un dispositivo offline con un nuevo backup y tomar un nuevo snapshot",
    dependencies=[
        Depends(validate_technician_device_access),
        Depends(require_device_operation("device_config_refresh")),
    ],
)
async def refresh_device_from_config(
    device_id: uuid.UUID,
    request: Request,
    upload: ConfigUpload = Depends(get_config_file_content),
    serial_number: Optional[str] = Form(
        None,
        max_length=32,
        description="Solo para equipos sin serial registrado cuando el backup no lo incluye",
    ),
    current_user: AuthenticatedUser = Depends(require_device_permission(DevicePermission.UPDATE)),
    service: Any = Depends(get_device_service),
):
    result = await service.refresh_device_from_config(
        device_id=device_id,
        file_content=upload.content,
        filename=upload.filename,
        serial_number=serial_number,
        metadata=_extract_metadata(request, current_user),
        executed_by=current_user.id,
    )
    device = result.device
    return DeviceConfigRefreshResponse.model_validate(
        {
            **DeviceResponse.model_validate(device).model_dump(),
            "detected_model": result.config_meta.model,
            "detected_build": result.config_meta.build,
            "detected_partitions": [p.name for p in device.partitions if p.is_active],
            "initial_audits": [audit.model_dump() for audit in result.audits],
            "previous_fortios_version": result.previous_version,
            "added_partitions": result.added_partitions,
            "deactivated_partitions": result.deactivated_partitions,
        }
    )


@router.get(
    "/{device_id}/partitions",
    response_model=list[DevicePartitionRead],
    summary="Listar particiones lógicas de un dispositivo",
    dependencies=[
        Depends(require_device_permission(DevicePermission.PARTITION_READ)),
        Depends(validate_technician_device_access),
    ],
)
async def list_device_partitions(
    device_id: uuid.UUID,
    devices_api=Depends(get_devices_api),
):
    return await devices_api.get_device_partitions(device_id)


@router.post(
    "/{device_id}/partitions/sync",
    response_model=DevicePartitionSyncResult,
    summary="Descubrir y sincronizar particiones del dispositivo",
    dependencies=[
        Depends(require_device_permission(DevicePermission.PARTITION_SYNC)),
        Depends(validate_technician_device_access),
        Depends(require_device_operation("device_sync")),
    ],
)
async def sync_device_partitions(
    device_id: uuid.UUID,
    kind: PartitionKind = Query(PartitionKind.VDOM),
    service: Any = Depends(get_device_service),
):
    return await service.sync_device_partitions(device_id=device_id, kind=kind)


@router.get(
    "/{device_id}",
    response_model=DeviceResponse,
    summary="Obtener detalle de un dispositivo por ID",
    dependencies=[
        Depends(require_device_permission(DevicePermission.READ)),
        Depends(validate_technician_device_access),
    ],
)
async def get_device(
    device_id: uuid.UUID,
    service: Any = Depends(get_device_service),
):
    return await service.get_device_for_response(device_id)


@router.patch(
    "/{device_id}",
    response_model=DeviceResponse,
    summary="Actualizar parámetros de conexión de un dispositivo",
)
async def update_device(
    device_id: uuid.UUID,
    payload: DeviceUpdate,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_device_permission(DevicePermission.UPDATE)),
    service: Any = Depends(get_device_service),
    _: None = Depends(require_device_operation("device_update")),
):
    metadata = _extract_metadata(request, current_user)
    return await service.update_device(device_id=device_id, data=payload, metadata=metadata)


@router.delete(
    "/{device_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Eliminar un dispositivo registrado",
)
async def delete_device(
    device_id: uuid.UUID,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_device_permission(DevicePermission.DELETE)),
    service: Any = Depends(get_device_service),
    _: None = Depends(require_device_operation("device_delete")),
):
    metadata = _extract_metadata(request, current_user)
    await service.delete_device(device_id=device_id, metadata=metadata)