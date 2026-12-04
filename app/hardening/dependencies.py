"""
Dependencias de FastAPI e Inyección de Contexto Autorizado para Hardening.
"""

import json
import uuid
from typing import Any, List, NamedTuple, Optional, Tuple, Union

from fastapi import Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.api import require_permission
from app.clients.api import ClientsAPI
from app.core.rbac.context import AuthenticatedUser
from app.devices.api import DevicesAPI
from app.hardening.api import HardeningAPI
from app.hardening.permissions import HardeningPermission
from app.hardening.repository import HardeningRepository
from app.hardening.schemas import (
    AuditConnectionConfig,
    AuditReportResponse,
    DeviceAuditRequest,
    FullDeviceAuditRequest,
    PartitionAuditRequest,
)
from app.hardening.service import HardeningService
from app.infrastructure.db.database import get_db
from app.infrastructure.integrations.factory import DeviceFetcherFactory
from app.infrastructure.cache.redis import get_redis


# --- PERMISOS Y SERVICIOS BASE ---

def require_hardening_permission(permission: HardeningPermission):
    return require_permission(permission.value)


def get_hardening_repository(db: AsyncSession = Depends(get_db)) -> HardeningRepository:
    return HardeningRepository(session=db)


def get_devices_api(db: AsyncSession = Depends(get_db)) -> DevicesAPI:
    return DevicesAPI(db=db)


def get_clients_api(db: AsyncSession = Depends(get_db)) -> ClientsAPI:
    return ClientsAPI(db=db)


def get_hardening_service(
    repo: HardeningRepository = Depends(get_hardening_repository),
    lock_client=Depends(get_redis),
) -> HardeningService:
    fetcher = DeviceFetcherFactory.get_fetcher(device_type="fortinet")
    return HardeningService(
        repository=repo,
        fetcher=fetcher,
        lock_client=lock_client,
    )


def get_hardening_api(
    db: AsyncSession = Depends(get_db),
    service: HardeningService = Depends(get_hardening_service),
) -> HardeningAPI:
    return HardeningAPI(session=db, service=service)


# --- RESOLUTORES DE INFRAESTRUCTURA Y CONEXIÓN ---

async def resolve_device_audit_connection(
    device_id: uuid.UUID,
    devices_api: DevicesAPI = Depends(get_devices_api),
) -> AuditConnectionConfig:
    """Resuelve credenciales y metadatos de red para el Sistema Maestro / Chasis Global."""
    conn = await devices_api.get_connection_data(device_id=device_id)
    if not conn:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No se encontraron datos de conexión válidos o activos para el dispositivo {device_id}.",
        )

    return AuditConnectionConfig(
        host=conn.host,
        port=conn.port,
        token=conn.decrypted_token,
        fortios_version=conn.fortios_version,
        serial_number=conn.serial_number,
        vdom="global",
        is_global=True,
        has_vdom_enabled=getattr(conn, "has_vdom_enabled", False),
        has_disk=conn.has_disk,
        max_vdoms=conn.max_vdoms,
        has_dedicated_mgmt=conn.has_dedicated_mgmt,
        hardware_model=conn.hardware_model,
        api_capabilities=conn.api_capabilities,
        interfaces=conn.interfaces,
    )


async def resolve_partition_audit_target(
    partition_id: uuid.UUID,
    devices_api: DevicesAPI = Depends(get_devices_api),
) -> Tuple[AuditConnectionConfig, uuid.UUID, str]:
    """
    Resuelve una partición, su dispositivo padre y las credenciales de conexión.
    Retorna (connection_config, parent_device_id, partition_name).
    """
    partition = await devices_api.get_partition(partition_id)
    if not partition:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Partición '{partition_id}' no encontrada.",
        )

    conn = await devices_api.get_connection_data(device_id=partition.device_id)
    if not conn:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No se encontraron datos de conexión para el dispositivo asociado a la partición '{partition.name}'.",
        )

    config = AuditConnectionConfig(
        host=conn.host,
        port=conn.port,
        token=conn.decrypted_token,
        fortios_version=conn.fortios_version,
        serial_number=conn.serial_number,
        vdom=partition.name,
        is_global=False,
        has_vdom_enabled=getattr(conn, "has_vdom_enabled", False),
        has_disk=conn.has_disk,
        max_vdoms=conn.max_vdoms,
        has_dedicated_mgmt=conn.has_dedicated_mgmt,
        hardware_model=conn.hardware_model,
        api_capabilities=conn.api_capabilities,
        interfaces=conn.interfaces,
    )
    return config, partition.device_id, partition.name


# --- HELPERS DE ENTRADA Y PARSING ---

def _split_adhoc_rule_ids(
    adhoc_rule_ids: Optional[Union[List[str], str]],
) -> List[str]:
    if not adhoc_rule_ids:
        return []

    if isinstance(adhoc_rule_ids, list):
        cleaned: List[str] = []
        for item in adhoc_rule_ids:
            if isinstance(item, str) and item.strip():
                cleaned.extend([r.strip() for r in item.split(",") if r.strip()])
            elif item:
                cleaned.append(str(item).strip())
        return cleaned

    raw_str = adhoc_rule_ids.strip()
    if not raw_str:
        return []

    if raw_str.startswith("[") and raw_str.endswith("]"):
        try:
            parsed = json.loads(raw_str)
            if isinstance(parsed, list):
                return [str(r).strip() for r in parsed if str(r).strip()]
        except (json.JSONDecodeError, ValueError):
            pass
        raw_str = raw_str.strip("[]")

    return [r.strip().strip('"') for r in raw_str.split(",") if r.strip()]


def parse_adhoc_rule_ids_form(
    adhoc_rule_ids: Optional[Union[List[str], str]] = Form(
        None,
        description="Lista opcional de UUID de reglas para evaluación ad-hoc (JSON array o CSV)",
    ),
) -> List[uuid.UUID]:
    raw_ids = _split_adhoc_rule_ids(adhoc_rule_ids)
    invalid: List[str] = []
    parsed_ids: List[uuid.UUID] = []
    for raw_id in raw_ids:
        try:
            parsed_ids.append(uuid.UUID(raw_id))
        except ValueError:
            invalid.append(raw_id)
    if invalid:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "message": "Los identificadores de reglas ad-hoc deben ser UUID válidos.",
                "invalid_rule_ids": invalid,
            },
        )
    return parsed_ids


async def get_backup_file_content(
    file: UploadFile = File(..., description="Archivo de backup de FortiOS (.conf o .txt)"),
) -> str:
    return (await get_backup_upload(file)).content


class BackupUpload(NamedTuple):
    content: str
    filename: Optional[str]


async def get_backup_upload(
    file: UploadFile = File(..., description="Archivo de backup de FortiOS (.conf o .txt)"),
) -> BackupUpload:
    """Contenido del backup junto con el nombre original (útil para detectar el serial)."""
    raw_bytes = await file.read()
    file_content = raw_bytes.decode("utf-8", errors="ignore")

    if not file_content.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="El archivo cargado está vacío.",
        )
    return BackupUpload(content=file_content, filename=file.filename)


# --- VALIDACIONES DE ACCESO POR RECURSO (RESOURCE RBAC) ---

async def validate_device_access(
    device_id: Optional[uuid.UUID],
    current_user: AuthenticatedUser,
    devices_api: DevicesAPI,
    clients_api: ClientsAPI,
) -> Any:
    if not device_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Se requiere un 'device_id' válido.",
        )

    device = await devices_api.get_device_by_id(device_id)
    if not device:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Dispositivo con ID '{device_id}' no encontrado.",
        )

    if current_user.is_superuser:
        return device

    owner_client_id = await devices_api.get_device_owner_client_id(device_id)
    if not owner_client_id or not await clients_api.is_technician_assigned(
        owner_client_id, current_user.id
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No tiene acceso al dispositivo firewall seleccionado.",
        )

    return device


async def validate_device_read_access(
    device_id: uuid.UUID,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.READ)
    ),
    devices_api: DevicesAPI = Depends(get_devices_api),
    clients_api: ClientsAPI = Depends(get_clients_api),
) -> uuid.UUID:
    """Valida lectura sobre el dispositivo del path y retorna su ID."""
    await validate_device_access(
        device_id=device_id,
        current_user=current_user,
        devices_api=devices_api,
        clients_api=clients_api,
    )
    return device_id


async def validate_partition_access(
    partition_id: Optional[uuid.UUID],
    current_user: AuthenticatedUser,
    devices_api: DevicesAPI,
    clients_api: ClientsAPI,
    require_active: bool = True,
) -> Any:
    if not partition_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Se requiere un 'partition_id' válido.",
        )

    partition = await devices_api.get_partition(partition_id)
    if not partition:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No se encontró la partición con ID '{partition_id}'.",
        )

    if require_active and not partition.is_active:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="La partición seleccionada no está activa.",
        )

    if current_user.is_superuser:
        return partition

    has_access = bool(
        partition.client_id
        and await clients_api.is_technician_assigned(
            partition.client_id, current_user.id
        )
    )
    if not has_access:
        owner_client_id = await devices_api.get_device_owner_client_id(
            partition.device_id
        )
        has_access = bool(
            owner_client_id
            and await clients_api.is_technician_assigned(
                owner_client_id, current_user.id
            )
        )

    if not has_access:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No tiene acceso a la partición seleccionada.",
        )

    return partition


async def validate_report_access(
    report_id: uuid.UUID,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.READ)
    ),
    service: HardeningService = Depends(get_hardening_service),
    devices_api: DevicesAPI = Depends(get_devices_api),
    clients_api: ClientsAPI = Depends(get_clients_api),
):
    report = await service.get_report_by_id(report_id)
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Reporte de auditoría no encontrado.",
        )

    if current_user.is_superuser:
        return report

    if report.partition_id:
        await validate_partition_access(
            partition_id=report.partition_id,
            current_user=current_user,
            devices_api=devices_api,
            clients_api=clients_api,
            require_active=False,
        )
    elif report.device_id:
        await validate_device_access(
            device_id=report.device_id,
            current_user=current_user,
            devices_api=devices_api,
            clients_api=clients_api,
        )
    else:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No tiene acceso al reporte de auditoría seleccionado.",
        )

    return report


# --- RESOLUTORES DE ACCESO Y CONEXIÓN AUTOCONTENIDOS ---

async def resolve_authorized_device_connection(
    payload: DeviceAuditRequest,
    current_user: AuthenticatedUser = Depends(require_hardening_permission(HardeningPermission.EXECUTE)),
    devices_api: DevicesAPI = Depends(get_devices_api),
    clients_api: ClientsAPI = Depends(get_clients_api),
) -> AuditConnectionConfig:
    """Valida el acceso al dispositivo y retorna la configuración de conexión resuelta."""
    await validate_device_access(
        device_id=payload.device_id,
        current_user=current_user,
        devices_api=devices_api,
        clients_api=clients_api,
    )
    return await resolve_device_audit_connection(
        device_id=payload.device_id,
        devices_api=devices_api,
    )


async def resolve_authorized_partition_target(
    payload: PartitionAuditRequest,
    current_user: AuthenticatedUser = Depends(require_hardening_permission(HardeningPermission.EXECUTE)),
    devices_api: DevicesAPI = Depends(get_devices_api),
    clients_api: ClientsAPI = Depends(get_clients_api),
) -> Tuple[AuditConnectionConfig, uuid.UUID, str]:
    """Valida el acceso a la partición y retorna su conexión y dispositivo padre."""
    await validate_partition_access(
        partition_id=payload.partition_id,
        current_user=current_user,
        devices_api=devices_api,
        clients_api=clients_api,
        require_active=True,
    )
    return await resolve_partition_audit_target(
        partition_id=payload.partition_id,
        devices_api=devices_api,
    )


# app/hardening/dependencies.py
async def resolve_authorized_full_device_targets(
    payload: FullDeviceAuditRequest,
    current_user: AuthenticatedUser = Depends(require_hardening_permission(HardeningPermission.EXECUTE)),
    devices_api: DevicesAPI = Depends(get_devices_api),
    clients_api: ClientsAPI = Depends(get_clients_api),
) -> Tuple[AuditConnectionConfig, List[Tuple[uuid.UUID, str]]]:
    await validate_device_access(
        device_id=payload.device_id,
        current_user=current_user,
        devices_api=devices_api,
        clients_api=clients_api,
    )
    conn_config = await resolve_device_audit_connection(
        device_id=payload.device_id,
        devices_api=devices_api,
    )

    partition_targets: List[Tuple[uuid.UUID, str]] = []

    if conn_config.has_vdom_enabled:
        partitions = await devices_api.get_device_partitions(payload.device_id)

        if payload.include_partition_ids:
            partitions = [item for item in partitions if item.id in payload.include_partition_ids]

        partition_targets = [
            (item.id, item.name) for item in partitions if item.is_active
        ]

    return conn_config, partition_targets


async def resolve_authorized_system_profile_targets(
    device_id: uuid.UUID,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.EXECUTE)
    ),
    devices_api: DevicesAPI = Depends(get_devices_api),
    clients_api: ClientsAPI = Depends(get_clients_api),
) -> Tuple[AuditConnectionConfig, List[Tuple[uuid.UUID, str]]]:
    return await resolve_authorized_full_device_targets(
        payload=FullDeviceAuditRequest(device_id=device_id),
        current_user=current_user,
        devices_api=devices_api,
        clients_api=clients_api,
    )


async def resolve_authorized_backup_device_target(
    device_id: uuid.UUID = Form(..., description="Dispositivo registrado al que pertenece el backup"),
    current_user: AuthenticatedUser = Depends(require_hardening_permission(HardeningPermission.EXECUTE)),
    devices_api: DevicesAPI = Depends(get_devices_api),
    clients_api: ClientsAPI = Depends(get_clients_api),
) -> Any:
    """Valida acceso multitenant al dispositivo y retorna sus particiones activas para el backup."""
    await validate_device_access(
        device_id=device_id,
        current_user=current_user,
        devices_api=devices_api,
        clients_api=clients_api,
    )
    target = await devices_api.get_backup_audit_target(device_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"El dispositivo {device_id} no está activo para auditorías.",
        )
    return target


async def resolve_authorized_backup_partition_target(
    partition_id: uuid.UUID = Form(..., description="Partición registrada a auditar desde el backup"),
    current_user: AuthenticatedUser = Depends(require_hardening_permission(HardeningPermission.EXECUTE)),
    devices_api: DevicesAPI = Depends(get_devices_api),
    clients_api: ClientsAPI = Depends(get_clients_api),
) -> Tuple[uuid.UUID, uuid.UUID, str, Optional[str]]:
    """Valida acceso a la partición y retorna (device_id, partition_id, partition_name, serial)."""
    partition = await validate_partition_access(
        partition_id=partition_id,
        current_user=current_user,
        devices_api=devices_api,
        clients_api=clients_api,
        require_active=True,
    )
    device = await devices_api.get_device(partition.device_id)
    serial_number = device.serial_number if device else None
    return partition.device_id, partition.id, partition.name, serial_number


async def get_authorized_partition_ids(
    current_user: AuthenticatedUser = Depends(require_hardening_permission(HardeningPermission.READ)),
    clients_api: ClientsAPI = Depends(get_clients_api),
    devices_api: DevicesAPI = Depends(get_devices_api),
) -> Optional[List[uuid.UUID]]:
    """Resuelve las particiones permitidas según multitenancy, o None para superusuario."""
    if current_user.is_superuser:
        return None

    client_ids = await clients_api.get_client_ids_for_technician(current_user.id)
    assigned_partitions = await devices_api.get_partitions_by_client_ids(client_ids)
    authorized_partition_ids = {partition.id for partition in assigned_partitions}
    owned_device_ids = {
        partition.device_id
        for partition in assigned_partitions
        if partition.is_root or partition.name.lower() == "root"
    }
    for device_id in owned_device_ids:
        partitions = await devices_api.get_device_partitions(device_id)
        authorized_partition_ids.update(partition.id for partition in partitions)

    return list(authorized_partition_ids)


async def resolve_audit_report_response(
    report=Depends(validate_report_access),
    devices_api: DevicesAPI = Depends(get_devices_api),
) -> AuditReportResponse:
    response = AuditReportResponse.model_validate(report)
    if response.partition_id is not None:
        names = await devices_api.get_partition_names([response.partition_id])
        response.partition_name = names.get(response.partition_id)
    return response