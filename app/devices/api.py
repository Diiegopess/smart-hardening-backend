"""
Fachada Pública del Módulo de Dispositivos (Inter-Mapeo entre Subdominios).
"""

import uuid
from typing import Optional
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import decrypt_secret
from app.devices.models import DeviceRegistrationSource, PartitionKind
from app.devices.repository import DeviceRepository
from app.devices.schemas import (
    DeviceBackupAuditTarget,
    DeviceConnectionData,
    DeviceInterfaceCreate,
    DevicePartitionRead,
    DeviceRead,
    DeviceResponse,
)


class DevicesAPI:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.device_repo = DeviceRepository(db)

    async def get_device(self, device_id: uuid.UUID) -> Optional[DeviceRead]:
        device = await self.device_repo.get_by_id(device_id)
        if not device:
            return None
        return DeviceRead.model_validate(device)

    async def get_device_partitions(
        self,
        device_id: uuid.UUID,
        active_only: bool = True,
        kind: Optional[PartitionKind] = None,
    ) -> list[DevicePartitionRead]:
        partitions = await self.device_repo.list_partitions(
            device_id, active_only=active_only
        )
        if kind is not None:
            partitions = [partition for partition in partitions if partition.kind == kind]
        return [DevicePartitionRead.model_validate(partition) for partition in partitions]

    async def get_partition(
        self, partition_id: uuid.UUID
    ) -> Optional[DevicePartitionRead]:
        partition = await self.device_repo.get_partition(partition_id)
        if not partition:
            return None
        return DevicePartitionRead.model_validate(partition)

    async def get_partition_names(
        self, partition_ids: list[uuid.UUID]
    ) -> dict[uuid.UUID, str]:
        """Resuelve nombres en lote, incluidas particiones inactivas del historial."""
        return await self.device_repo.get_partition_names(partition_ids)

    async def get_partitions_by_client_ids(
        self, client_ids: list[uuid.UUID]
    ) -> list[DevicePartitionRead]:
        partitions = await self.device_repo.list_partitions_by_client_ids(client_ids)
        return [DevicePartitionRead.model_validate(partition) for partition in partitions]

    async def has_partitions_for_client(self, client_id: uuid.UUID) -> bool:
        return await self.device_repo.has_partitions_for_client(client_id)

    async def get_device_owner_client_id(
        self, device_id: uuid.UUID
    ) -> Optional[uuid.UUID]:
        partitions = await self.device_repo.list_partitions(device_id)
        owner_partition = next(
            (
                partition
                for partition in partitions
                if partition.is_root or partition.name.lower() == "root"
            ),
            None,
        )
        return owner_partition.client_id if owner_partition else None

    async def get_device_by_id(self, device_id: uuid.UUID) -> Optional[DeviceResponse]:
        """Obtiene un dispositivo por su ID expuesto como DTO."""
        device = await self.device_repo.get_by_id(device_id)
        if not device:
            return None
        return DeviceResponse.model_validate(device)

    async def is_config_file_device(self, device_id: uuid.UUID) -> bool:
        """True si el dispositivo se registró desde un archivo .conf (sin conectividad en vivo)."""
        device = await self.device_repo.get_by_id(device_id)
        return bool(
            device and device.registration_source is DeviceRegistrationSource.CONFIG_FILE
        )

    async def get_backup_audit_target(
        self, device_id: uuid.UUID
    ) -> Optional[DeviceBackupAuditTarget]:
        """Datos mínimos para auditar un backup .conf: particiones activas sin exponer el ORM."""
        device = await self.device_repo.get_by_id(device_id)
        if not device or not device.is_active:
            return None
        partitions = await self.device_repo.list_partitions(device_id, active_only=True)
        return DeviceBackupAuditTarget(
            device_id=device.id,
            has_partitions_enabled=device.has_partitions_enabled,
            registration_source=device.registration_source,
            serial_number=device.serial_number,
            partitions=[(partition.id, partition.name) for partition in partitions],
        )

    async def get_connection_data(
        self, device_id: uuid.UUID, *, allow_inactive: bool = False
    ) -> Optional[DeviceConnectionData]:
        """
        Recupera los datos de red, versión de FortiOS y credenciales descifradas 
        necesarias para conectores remotos (p. ej. sincronización de VDOMs o Hardening).
        """
        device = await self.device_repo.get_by_id(device_id)
        if (
            not device
            or (not device.is_active and not allow_inactive)
            or not device.encrypted_api_token
            or not device.host
            or device.registration_source is DeviceRegistrationSource.CONFIG_FILE
        ):
            return None

        token_decrypted = decrypt_secret(device.encrypted_api_token)
        return DeviceConnectionData(
            device_id=device.id,
            host=device.host,
            port=device.port or 443,
            decrypted_token=token_decrypted,
            fortios_version=device.os_version,
            serial_number=device.serial_number,
            has_vdom_enabled=device.has_partitions_enabled,
            has_disk=device.has_disk,
            max_vdoms=device.max_vdoms,
            hardware_model=device.hardware_model,
            api_capabilities=device.api_capabilities,
            interfaces=[
                DeviceInterfaceCreate(
                    name=interface.name,
                    type=interface.type,
                    role=interface.role,
                    is_management=interface.is_management,
                    partition_id=interface.partition_id,
                )
                for interface in device.interfaces
            ],
            has_dedicated_mgmt=(
                any(interface.is_management for interface in device.interfaces)
                if device.interfaces else None
            ),
        )