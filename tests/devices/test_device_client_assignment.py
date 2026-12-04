import uuid
from unittest.mock import AsyncMock

import pytest

from app.devices.models import DevicePartition, FortigateDevice, PartitionKind
from app.devices.schemas import DeviceUpdate
from app.devices.service import DeviceService


@pytest.mark.anyio
async def test_update_device_commits_root_partition_client_assignment():
    device_id = uuid.uuid4()
    client_id = uuid.uuid4()
    device = FortigateDevice(
        id=device_id,
        name="FW-TEST",
        host="10.0.0.1",
        port=443,
        encrypted_api_token="encrypted-token",
        os_version="7.2",
        has_partitions_enabled=True,
        is_active=True,
    )
    root_partition = DevicePartition(
        id=uuid.uuid4(),
        device_id=device_id,
        client_id=None,
        name="root",
        kind=PartitionKind.VDOM,
        is_root=True,
        is_active=True,
    )
    db = AsyncMock()
    clients_api = AsyncMock()
    service = DeviceService(db=db, clients_api=clients_api, prober=AsyncMock())
    service.repo = AsyncMock()
    service.repo.get_by_id.return_value = device
    service.repo.get_root_partition.return_value = root_partition
    service.repo.update.return_value = device

    await service.update_device(
        device_id=device_id,
        data=DeviceUpdate(client_id=client_id),
    )

    assert root_partition.client_id == client_id
    service.repo.update.assert_awaited_once_with(device)
    db.commit.assert_awaited_once()
