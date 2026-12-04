import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.clients.api import ClientsAPI
from app.clients.exceptions import (
    ClientAlreadyExistsError,
    ClientHasDevicePartitionsError,
    InvalidTechnicianAssignmentError,
)
from app.clients.models import Client
from app.clients.schemas import ClientCreate, ClientUpdate
from app.clients.service import ClientService
from app.devices.api import DevicesAPI
from app.devices.models import DevicePartition
from app.users.api import UsersAPI
from tests.support.factories.client_factory import ClientFactory
from tests.support.factories.device_factory import DeviceFactory
from tests.support.factories.user_factory import UserFactory


@pytest.mark.integration
async def test_create_rejects_name_and_tax_id_collisions_across_different_clients(
    db_session: AsyncSession,
):
    await ClientFactory.create(
        db_session,
        name="Collision Client",
        tax_id="TAX-NAME-COLLISION",
    )
    await ClientFactory.create(
        db_session,
        name="Other Client",
        tax_id="TAX-ID-COLLISION",
    )
    service = ClientService(
        db=db_session,
        users_api=UsersAPI(db_session),
        devices_api=DevicesAPI(db_session),
    )

    with pytest.raises(ClientAlreadyExistsError):
        await service.create_client(
            ClientCreate(
                name="Collision Client",
                tax_id="TAX-ID-COLLISION",
            )
        )


@pytest.mark.integration
async def test_clients_api_returns_assigned_client_ids_for_technician(
    db_session: AsyncSession,
):
    technician = await UserFactory.create_user(db_session)
    active_client = await ClientFactory.create(
        db_session,
        technicians=[technician],
    )
    await ClientFactory.create(
        db_session,
        is_active=False,
        technicians=[technician],
    )

    client_ids = await ClientsAPI(db_session).get_client_ids_for_technician(
        technician.id
    )

    assert client_ids == [active_client.id]


@pytest.mark.integration
async def test_update_rejects_name_tax_id_collision_across_clients(
    db_session: AsyncSession,
):
    await ClientFactory.create(
        db_session,
        name="Existing Name",
        tax_id="TAX-UPDATE-COLLISION-1",
    )
    other_client = await ClientFactory.create(
        db_session,
        name="Target Client",
        tax_id="TAX-UPDATE-COLLISION-2",
    )
    service = ClientService(
        db=db_session,
        users_api=UsersAPI(db_session),
        devices_api=DevicesAPI(db_session),
    )

    with pytest.raises(ClientAlreadyExistsError):
        await service.update_client(
            client_id=other_client.id,
            data=ClientUpdate(
                name="Existing Name",
                tax_id="TAX-UPDATE-COLLISION-1",
            ),
        )


@pytest.mark.integration
async def test_failed_technician_assignment_does_not_remove_existing_assignment(
    db_session: AsyncSession,
):
    assigned = await UserFactory.create_user(db_session)
    client = await ClientFactory.create(db_session, technicians=[assigned])
    service = ClientService(
        db=db_session,
        users_api=UsersAPI(db_session),
        devices_api=DevicesAPI(db_session),
    )

    with pytest.raises(InvalidTechnicianAssignmentError):
        await service.assign_technicians(
            client_id=client.id,
            technician_ids=[uuid.uuid4()],
        )

    persisted = await ClientService(
        db=db_session,
        users_api=UsersAPI(db_session),
        devices_api=DevicesAPI(db_session),
    ).get_by_id_or_fail(client.id)
    assert [technician.id for technician in persisted.assigned_technicians] == [
        assigned.id
    ]


@pytest.mark.integration
async def test_assigning_duplicate_technician_ids_is_idempotent(
    db_session: AsyncSession,
):
    technician = await UserFactory.create_user(db_session)
    client = await ClientFactory.create(db_session)
    service = ClientService(
        db=db_session,
        users_api=UsersAPI(db_session),
        devices_api=DevicesAPI(db_session),
    )

    updated = await service.assign_technicians(
        client_id=client.id,
        technician_ids=[technician.id, technician.id],
    )

    assert [assigned.id for assigned in updated.assigned_technicians] == [
        technician.id
    ]


@pytest.mark.integration
async def test_delete_rejects_clients_with_device_partitions(
    db_session: AsyncSession,
):
    client = await ClientFactory.create(db_session)
    device = await DeviceFactory.create(db_session)
    db_session.add(
        DevicePartition(
            device_id=device.id,
            client_id=client.id,
            name="root",
        )
    )
    await db_session.flush()
    service = ClientService(
        db=db_session,
        users_api=UsersAPI(db_session),
        devices_api=DevicesAPI(db_session),
    )

    with pytest.raises(ClientHasDevicePartitionsError):
        await service.delete_client(client.id)

    assert await db_session.get(Client, client.id) is not None
