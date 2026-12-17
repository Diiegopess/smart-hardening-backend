import uuid
from sqlalchemy.ext.asyncio import AsyncSession

from app.devices.models import DevicePartition, PartitionKind
from tests.support.factories.device_factory import DeviceFactory


class VDOMFactory:
    @staticmethod
    async def create(
        db: AsyncSession,
        device_id: uuid.UUID | None = None,
        client_id: uuid.UUID | None = None,
        name: str | None = None,
        is_root: bool = False,
        is_active: bool = True,
        **kwargs,
    ) -> DevicePartition:
        if device_id is None:
            device = await DeviceFactory.create(db)
            device_id = device.id

        partition = DevicePartition(
            id=kwargs.get("id", uuid.uuid4()),
            device_id=device_id,
            client_id=client_id,
            name=name or f"vdom-{uuid.uuid4().hex[:6]}",
            kind=kwargs.get("kind", PartitionKind.VDOM),
            is_root=is_root,
            is_active=is_active,
        )
        db.add(partition)
        await db.flush()
        return partition
