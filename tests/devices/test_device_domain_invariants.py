import pytest
from unittest.mock import AsyncMock
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import decrypt_secret
from app.clients.api import ClientsAPI
from app.devices.api import DevicesAPI
from app.devices.exceptions import DeviceConnectionError
from app.devices.schemas import ConnectivityCheckResult, DeviceUpdate
from app.devices.service import DeviceService
from tests.support.factories.device_factory import DeviceFactory


@pytest.mark.integration
async def test_updating_api_token_persists_only_encrypted_value(
    db_session: AsyncSession,
):
    device = await DeviceFactory.create(db_session)
    prober = AsyncMock()
    prober.probe.return_value = ConnectivityCheckResult(
        is_reachable=True, serial_number=device.serial_number
    )
    service = DeviceService(
        db=db_session,
        clients_api=ClientsAPI(db_session),
        prober=prober,
        fetcher=AsyncMock(fetch_endpoints_data=AsyncMock(
            return_value={"system/interface": {"results": []}}
        )),
    )
    new_token = "updated-api-token-value"

    updated = await service.update_device(
        device_id=device.id,
        data=DeviceUpdate(api_token=new_token),
    )

    assert updated.encrypted_api_token != new_token
    assert decrypt_secret(updated.encrypted_api_token) == new_token


@pytest.mark.integration
async def test_updating_device_to_another_devices_host_is_rejected(
    db_session: AsyncSession,
):
    first = await DeviceFactory.create(db_session)
    second = await DeviceFactory.create(db_session)
    service = DeviceService(
        db=db_session,
        clients_api=ClientsAPI(db_session),
    )

    from app.devices.exceptions import DeviceAlreadyExistsError

    with pytest.raises(DeviceAlreadyExistsError):
        await service.update_device(
            device_id=first.id,
            data=DeviceUpdate(host=second.host),
        )

    assert first.host != second.host


@pytest.mark.integration
async def test_inactive_device_is_not_probed_or_exposed_for_connections(
    db_session: AsyncSession,
):
    device = await DeviceFactory.create(db_session, is_active=False)
    service = DeviceService(
        db=db_session,
        clients_api=ClientsAPI(db_session),
    )

    with pytest.raises(DeviceConnectionError):
        await service.test_existing_device_connectivity(device.id)

    connection_data = await DevicesAPI(db_session).get_connection_data(device.id)
    assert connection_data is None
