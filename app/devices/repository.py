"""
Repositorio de Persistencia para Dispositivos Físicos (Chasis).
"""

import uuid
import logging
from typing import Optional, Sequence
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.devices.models import DeviceInterface, DevicePartition, Device, PartitionKind, utc_now
from app.devices.schemas import DeviceInterfaceCreate
from app.devices.exceptions import DeviceNotFoundError

logger = logging.getLogger(__name__)


class DeviceRepository:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def get_partition_names(
        self, partition_ids: list[uuid.UUID]
    ) -> dict[uuid.UUID, str]:
        if not partition_ids:
            return {}
        result = await self.db.execute(
            select(DevicePartition.id, DevicePartition.name).where(
                DevicePartition.id.in_(partition_ids)
            )
        )
        return {partition_id: name for partition_id, name in result}

    async def get_by_id(self, device_id: uuid.UUID) -> Optional[Device]:
        """Obtiene un dispositivo por su ID primario."""
        stmt = select(Device).where(Device.id == device_id)
        res = await self.db.execute(stmt)
        return res.scalar_one_or_none()

    async def get_by_host(self, host: str) -> Optional[Device]:
        """Obtiene un dispositivo por su IP o FQDN."""
        stmt = select(Device).where(Device.host == host)
        res = await self.db.execute(stmt)
        return res.scalar_one_or_none()

    async def get_by_serial_number(self, serial_number: str) -> Optional[Device]:
        """Busca cualquier dispositivo (en vivo u offline) por número de serie, sin distinguir mayúsculas."""
        stmt = select(Device).where(
            func.upper(Device.serial_number) == serial_number.strip().upper()
        )
        res = await self.db.execute(stmt)
        return res.scalars().first()

    async def get_multi(
        self, 
        skip: int = 0, 
        limit: int = 50, 
        client_id: Optional[uuid.UUID] = None,
        assigned_client_ids: Optional[list[uuid.UUID]] = None,
    ) -> Sequence[Device]:
        """
        Obtiene una lista paginada de dispositivos.
        Si se especifica client_id, filtra a través de las particiones asignadas.
        """
        stmt = select(Device)
        if assigned_client_ids is not None:
            if not assigned_client_ids:
                return []
            stmt = stmt.where(
                Device.id.in_(
                    select(DevicePartition.device_id).where(
                        DevicePartition.client_id.in_(assigned_client_ids),
                        or_(
                            DevicePartition.is_root.is_(True),
                            func.lower(DevicePartition.name) == "root",
                        ),
                    )
                )
            )
        if client_id is not None:
            stmt = stmt.where(
                Device.id.in_(
                    select(DevicePartition.device_id).where(
                        DevicePartition.client_id == client_id
                    )
                )
            )

        stmt = (
            stmt
            .offset(skip)
            .limit(limit)
            .order_by(Device.created_at.desc())
        )
        res = await self.db.execute(stmt)
        return res.scalars().all()

    async def list_partitions(
        self,
        device_id: uuid.UUID,
        active_only: bool = False,
    ) -> Sequence[DevicePartition]:
        stmt = select(DevicePartition).where(DevicePartition.device_id == device_id)
        if active_only:
            stmt = stmt.where(DevicePartition.is_active.is_(True))
        stmt = stmt.order_by(DevicePartition.name)
        result = await self.db.execute(stmt)
        return result.scalars().all()

    async def list_partitions_by_client_ids(
        self, client_ids: list[uuid.UUID]
    ) -> Sequence[DevicePartition]:
        if not client_ids:
            return []
        result = await self.db.execute(
            select(DevicePartition).where(
                DevicePartition.client_id.in_(client_ids),
                DevicePartition.is_active.is_(True),
            )
        )
        return result.scalars().all()

    async def has_partitions_for_client(self, client_id: uuid.UUID) -> bool:
        result = await self.db.execute(
            select(DevicePartition.id)
            .where(DevicePartition.client_id == client_id)
            .limit(1)
        )
        return result.scalar_one_or_none() is not None

    async def get_partition(
        self, partition_id: uuid.UUID
    ) -> Optional[DevicePartition]:
        result = await self.db.execute(
            select(DevicePartition).where(DevicePartition.id == partition_id)
        )
        return result.scalar_one_or_none()

    async def get_partition_by_name(
        self,
        device_id: uuid.UUID,
        name: str,
        kind: PartitionKind,
    ) -> Optional[DevicePartition]:
        result = await self.db.execute(
            select(DevicePartition).where(
                DevicePartition.device_id == device_id,
                DevicePartition.name == name,
                DevicePartition.kind == kind,
            )
        )
        return result.scalar_one_or_none()

    async def get_root_partition(
        self, device_id: uuid.UUID
    ) -> Optional[DevicePartition]:
        result = await self.db.execute(
            select(DevicePartition)
            .where(
                DevicePartition.device_id == device_id,
                or_(
                    DevicePartition.is_root.is_(True),
                    func.lower(DevicePartition.name) == "root",
                ),
            )
            .order_by(DevicePartition.is_root.desc(), DevicePartition.name)
            .limit(1)
        )
        return result.scalar_one_or_none()

    async def sync_partitions(
        self,
        device_id: uuid.UUID,
        discovered: Sequence[tuple[str, PartitionKind, bool]],
        *,
        commit: bool = True,
    ) -> tuple[int, int]:
        created = 0
        unchanged = 0
        if any(is_root for _, _, is_root in discovered):
            for partition in await self.list_partitions(device_id):
                partition.is_root = False

        for name, kind, is_root in discovered:
            existing = await self.get_partition_by_name(device_id, name, kind)
            if existing is None:
                self.db.add(
                    DevicePartition(
                        device_id=device_id,
                        name=name,
                        kind=kind,
                        is_root=is_root,
                        is_active=True,
                    )
                )
                created += 1
            else:
                existing.is_active = True
                existing.is_root = is_root
                unchanged += 1
        if commit:
            await self.db.commit()
        else:
            await self.db.flush()
        return created, unchanged

    async def create(self, device: Device) -> Device:
        """
        Persiste un nuevo dispositivo en la sesión.
        Usa flush() para asignar ID y mantener la transacción viva
        mientras se crea la VDOM 'root'.
        """
        self.db.add(device)
        await self.db.flush()
        await self.db.refresh(device)
        return device

    async def sync_interfaces(
        self,
        device_id: uuid.UUID,
        interfaces: Sequence[DeviceInterfaceCreate],
    ) -> list[DeviceInterface]:
        """Upsert por (device_id, name) y eliminación de ausentes, sin commit."""
        names = [interface.name for interface in interfaces]
        if len(names) != len(set(names)):
            logger.error("Duplicate interface names in inventory for device %s", device_id)
            raise ValueError("Interface names must be unique within a device.")

        async with self.db.begin_nested():
            # Serializa los reemplazos concurrentes del mismo inventario.
            parent_id = await self.db.scalar(
                select(Device.id).where(Device.id == device_id).with_for_update()
            )
            if parent_id is None:
                raise DeviceNotFoundError()

            partition_ids = {
                interface.partition_id for interface in interfaces
                if interface.partition_id is not None
            }
            if partition_ids:
                owned = set(await self.db.scalars(
                    select(DevicePartition.id).where(
                        DevicePartition.device_id == device_id,
                        DevicePartition.id.in_(partition_ids),
                    )
                ))
                if owned != partition_ids:
                    logger.error("Interface partition does not belong to device %s", device_id)
                    raise ValueError("Interface partitions must belong to the same device.")

            existing = {
                interface.name: interface for interface in await self.db.scalars(
                    select(DeviceInterface).where(DeviceInterface.device_id == device_id)
                )
            }
            synced = []
            now = utc_now()
            for data in interfaces:
                interface = existing.pop(data.name, None)
                if interface is None:
                    interface = DeviceInterface(device_id=device_id, name=data.name)
                    self.db.add(interface)
                interface.partition_id = data.partition_id
                interface.type = data.type
                interface.role = data.role
                interface.is_management = data.is_management
                interface.last_synced_at = now
                synced.append(interface)
            for interface in existing.values():
                await self.db.delete(interface)
            await self.db.flush()
        return synced

    async def update(self, device: Device) -> Device:
        """Actualiza el estado de un dispositivo existente."""
        await self.db.flush()
        await self.db.refresh(device)
        return device

    async def delete(self, device: Device) -> None:
        """Elimina un dispositivo de la base de datos."""
        await self.db.delete(device)
        await self.db.flush()