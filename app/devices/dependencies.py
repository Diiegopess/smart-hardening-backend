"""
Dependencias para el Dominio de Dispositivos.
"""

import uuid
from typing import AsyncIterator, NamedTuple, Optional

from fastapi import Depends, File, HTTPException, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.api import get_current_user, require_permission
from app.clients.api import ClientsAPI
from app.core.events.interfaces import IEventPublisher
from app.core.rbac.context import AuthenticatedUser
from app.devices.api import DevicesAPI
from app.devices.exceptions import DeviceOperationConflictError
from app.devices.permissions import DevicePermission
from app.devices.schemas import ConfigFileMetadata, InitialConfigAudit
from app.devices.service import (
    ConfigAuditPort,
    ConfigInspectorPort,
    DeviceService,
    LiveDeviceAuditPort,
)
from app.hardening.api import HardeningAPI
from app.infrastructure.brokers.factory import get_event_publisher
from app.infrastructure.db.database import get_db
from app.infrastructure.integrations.fortinet.prober import FortinetProber
from app.infrastructure.integrations.base import BaseConfigFetcher
from app.infrastructure.integrations.fortinet.fetcher import FortinetConfigFetcher
from app.infrastructure.cache.redis import (
    DeviceOperationLockedError,
    device_operation_lock,
    get_redis,
)


class HardeningConfigInspector:
    """Adaptador del puerto de inspección que delega el parsing en la fachada de Hardening."""

    def inspect_config(
        self, file_content: str, filename: Optional[str] = None
    ) -> ConfigFileMetadata:
        inspection = HardeningAPI.inspect_backup_file(file_content, filename)
        return ConfigFileMetadata(
            model=inspection.model,
            firmware_version=inspection.firmware_version,
            build=inspection.build,
            hostname=inspection.hostname,
            serial_number=inspection.serial_number,
            vdom_enabled=inspection.vdom_enabled,
            partition_names=inspection.vdom_names,
            interfaces=inspection.interfaces,
        )


def get_config_inspector() -> ConfigInspectorPort:
    return HardeningConfigInspector()


class HardeningConfigAuditor:
    """Adaptador del puerto de auditoría inicial: delega en la fachada de Hardening (misma sesión)."""

    def __init__(self, db: AsyncSession):
        self._hardening_api = HardeningAPI(session=db)

    async def audit_registered_config(
        self,
        file_content: str,
        device_id: uuid.UUID,
        partition_targets: list[tuple[uuid.UUID, str]],
        has_partitions_enabled: bool,
        executed_by: uuid.UUID | None = None,
    ) -> list[InitialConfigAudit]:
        results = await self._hardening_api.audit_backup_with_system_profiles(
            file_content=file_content,
            device_id=device_id,
            partition_targets=partition_targets,
            has_partitions_enabled=has_partitions_enabled,
            executed_by=executed_by,
        )
        return [InitialConfigAudit.model_validate(result.model_dump()) for result in results]


class HardeningLiveDeviceAuditor:
    """Genera snapshots por perfil del sistema dentro de la sesión de registro."""

    def __init__(self, db: AsyncSession):
        self._hardening_api = HardeningAPI(session=db)

    async def audit_registered_device(
        self, device_id: uuid.UUID, executed_by: uuid.UUID | None = None
    ) -> uuid.UUID:
        return await self._hardening_api.audit_registered_device(
            device_id=device_id,
            executed_by=executed_by,
        )


def get_config_auditor(db: AsyncSession = Depends(get_db)) -> ConfigAuditPort:
    return HardeningConfigAuditor(db)


def get_live_device_auditor(db: AsyncSession = Depends(get_db)) -> LiveDeviceAuditPort:
    return HardeningLiveDeviceAuditor(db)


class ConfigUpload(NamedTuple):
    content: str
    filename: Optional[str]


async def get_config_file_content(
    file: UploadFile = File(..., description="Backup de configuración de FortiOS (.conf o .txt)"),
) -> ConfigUpload:
    file_content = (await file.read()).decode("utf-8", errors="ignore")
    if not file_content.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="El archivo cargado está vacío.",
        )
    return ConfigUpload(content=file_content, filename=file.filename)


def require_device_permission(permission: DevicePermission):
    """Dependency helper para validar permisos del dominio de dispositivos."""
    return require_permission(permission.value)


def get_device_prober() -> FortinetProber:
    """Inyector del prober desde la capa central de integraciones."""
    return FortinetProber()


def get_device_fetcher() -> BaseConfigFetcher:
    return FortinetConfigFetcher()


def get_clients_api(db: AsyncSession = Depends(get_db)) -> ClientsAPI:
    return ClientsAPI(db=db)


def get_devices_api(db: AsyncSession = Depends(get_db)) -> DevicesAPI:
    return DevicesAPI(db=db)


def require_device_operation(operation: str):
    async def guard_device_operation(
        device_id: uuid.UUID,
        redis_client=Depends(get_redis),
    ) -> AsyncIterator[None]:
        try:
            async with device_operation_lock(redis_client, device_id, operation):
                yield
        except DeviceOperationLockedError as exc:
            raise DeviceOperationConflictError(exc.active_operation) from exc

    return guard_device_operation


async def validate_technician_device_access(
    device_id: uuid.UUID,
    current_user: AuthenticatedUser = Depends(get_current_user),
    devices_api: DevicesAPI = Depends(get_devices_api),
    clients_api: ClientsAPI = Depends(get_clients_api),
) -> None:
    device = await devices_api.get_device_by_id(device_id)
    if not device:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Dispositivo con ID '{device_id}' no encontrado.",
        )
    if current_user.is_superuser or bool(
        current_user.permissions
        & {"devices:create", "devices:update", "devices:delete"}
    ):
        return

    client_id = await devices_api.get_device_owner_client_id(device_id)
    if not client_id or not await clients_api.is_technician_assigned(
        client_id=client_id,
        user_id=current_user.id,
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No tiene acceso al dispositivo firewall seleccionado.",
        )


async def get_assigned_device_client_ids(
    current_user: AuthenticatedUser = Depends(
        require_device_permission(DevicePermission.READ)
    ),
    clients_api: ClientsAPI = Depends(get_clients_api),
) -> list[uuid.UUID] | None:
    if current_user.is_superuser or bool(
        current_user.permissions
        & {"devices:create", "devices:update", "devices:delete"}
    ):
        return None
    return await clients_api.get_client_ids_for_technician(current_user.id)


def get_device_service(
    db: AsyncSession = Depends(get_db),
    publisher: IEventPublisher = Depends(get_event_publisher),
    prober: FortinetProber = Depends(get_device_prober),
    clients_api: ClientsAPI = Depends(get_clients_api),
    config_inspector: ConfigInspectorPort = Depends(get_config_inspector),
    config_auditor: ConfigAuditPort = Depends(get_config_auditor),
    live_auditor: LiveDeviceAuditPort = Depends(get_live_device_auditor),
    fetcher: BaseConfigFetcher = Depends(get_device_fetcher),
    lock_client=Depends(get_redis),
) -> DeviceService:
    return DeviceService(
        db=db,
        publisher=publisher,
        prober=prober,
        clients_api=clients_api,
        config_inspector=config_inspector,
        config_auditor=config_auditor,
        live_auditor=live_auditor,
        fetcher=fetcher,
        lock_client=lock_client,
    )