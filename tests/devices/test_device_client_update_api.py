import uuid
from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.core.rbac.context import AuthenticatedUser
from app.devices.models import DevicePartition, PartitionKind
from app.infrastructure.brokers.factory import get_event_publisher
from app.main import app
from tests.support.factories.client_factory import ClientFactory
from tests.support.factories.device_factory import DeviceFactory


@pytest.fixture(autouse=True)
def override_test_dependencies(db_session: AsyncSession):
    # Replica la configuración de producción (AsyncSessionLocal usa autoflush=False).
    db_session.sync_session.autoflush = False
    mock_user = AuthenticatedUser(
        id=uuid.uuid4(), email="admin.test@example.com", is_superuser=True
    )

    async def _mock_get_current_user():
        return mock_user

    app.dependency_overrides[get_current_user] = _mock_get_current_user
    app.dependency_overrides[get_event_publisher] = lambda: AsyncMock()
    yield
    app.dependency_overrides.pop(get_current_user, None)
    app.dependency_overrides.pop(get_event_publisher, None)


async def _root_client_id(db: AsyncSession, device_id: uuid.UUID):
    result = await db.execute(
        select(DevicePartition.client_id)
        .where(
            DevicePartition.device_id == device_id,
            DevicePartition.is_root.is_(True),
        )
        .execution_options(populate_existing=True)
    )
    return result.scalar_one()


async def _device_with_root(db: AsyncSession, client_id=None):
    device = await DeviceFactory.create(db=db, has_vdom_enabled=False)
    result = await db.execute(
        select(DevicePartition).where(
            DevicePartition.device_id == device.id,
            DevicePartition.is_root.is_(True),
        )
    )
    root = result.scalar_one_or_none()
    if root is None:
        root = DevicePartition(
            device_id=device.id,
            name="root",
            kind=PartitionKind.VDOM,
            is_root=True,
            is_active=True,
        )
        db.add(root)
    root.client_id = client_id
    await db.flush()
    return device


@pytest.mark.anyio
async def test_patch_device_changes_root_partition_client(
    async_client: AsyncClient, db_session: AsyncSession
):
    old_client = await ClientFactory.create(db=db_session)
    new_client = await ClientFactory.create(db=db_session)
    device = await _device_with_root(db_session, old_client.id)

    response = await async_client.patch(
        f"/api/v1/devices/{device.id}",
        json={"name": device.name, "client_id": str(new_client.id)},
    )

    assert response.status_code == 200, response.text
    assert await _root_client_id(db_session, device.id) == new_client.id
    body = response.json()
    assert [p["client_id"] for p in body["partitions"] if p["is_root"]] == [
        str(new_client.id)
    ]

    listed = await async_client.get(f"/api/v1/devices/{device.id}/partitions")
    assert listed.status_code == 200, listed.text
    assert [p["client_id"] for p in listed.json() if p["is_root"]] == [
        str(new_client.id)
    ]


@pytest.mark.anyio
async def test_patch_device_assigns_client_when_none_assigned(
    async_client: AsyncClient, db_session: AsyncSession
):
    client = await ClientFactory.create(db=db_session)
    device = await _device_with_root(db_session, None)

    response = await async_client.patch(
        f"/api/v1/devices/{device.id}", json={"client_id": str(client.id)}
    )

    assert response.status_code == 200, response.text
    assert await _root_client_id(db_session, device.id) == client.id


@pytest.mark.anyio
async def test_patch_device_unassigns_client_with_null(
    async_client: AsyncClient, db_session: AsyncSession
):
    client = await ClientFactory.create(db=db_session)
    device = await _device_with_root(db_session, client.id)

    response = await async_client.patch(
        f"/api/v1/devices/{device.id}", json={"client_id": None}
    )

    assert response.status_code == 200, response.text
    assert await _root_client_id(db_session, device.id) is None


@pytest.mark.anyio
async def test_patch_device_reuses_root_named_partition_not_flagged_as_root(
    async_client: AsyncClient, db_session: AsyncSession
):
    client = await ClientFactory.create(db=db_session)
    device = await DeviceFactory.create(db=db_session, has_vdom_enabled=True)
    existing = (
        await db_session.execute(
            select(DevicePartition).where(DevicePartition.device_id == device.id)
        )
    ).scalars().all()
    for partition in existing:
        await db_session.delete(partition)
    db_session.add(
        DevicePartition(
            device_id=device.id,
            name="root",
            kind=PartitionKind.VDOM,
            is_root=False,
            is_active=True,
        )
    )
    await db_session.flush()
    device_id, client_id = device.id, client.id

    response = await async_client.patch(
        f"/api/v1/devices/{device_id}", json={"client_id": str(client_id)}
    )

    assert response.status_code == 200, response.text
    db_session.expire_all()
    rows = (
        await db_session.execute(
            select(DevicePartition).where(DevicePartition.device_id == device_id)
        )
    ).scalars().all()
    assert len(rows) == 1
    assert rows[0].client_id == client_id


@pytest.mark.anyio
async def test_patch_device_without_client_id_keeps_assignment(
    async_client: AsyncClient, db_session: AsyncSession
):
    client = await ClientFactory.create(db=db_session)
    device = await _device_with_root(db_session, client.id)

    response = await async_client.patch(
        f"/api/v1/devices/{device.id}", json={"name": "FW-RENAMED"}
    )

    assert response.status_code == 200, response.text
    assert await _root_client_id(db_session, device.id) == client.id
