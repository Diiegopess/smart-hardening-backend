import uuid
from unittest.mock import AsyncMock

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.clients.api import ClientsAPI
from app.devices.exceptions import DeviceIdentityMismatchError
from app.devices.models import Device
from app.devices.schemas import ConnectivityCheckResult, DeviceUpdate
from app.devices.service import DeviceService
from tests.support.factories.device_factory import DeviceFactory


class IdentityProber:
    def __init__(self, serial_number: str) -> None:
        self.serial_number = serial_number
        self.calls: list[tuple[str, int, str]] = []

    async def probe(self, host: str, port: int, api_token: str):
        self.calls.append((host, port, api_token))
        return ConnectivityCheckResult(
            is_reachable=True,
            serial_number=self.serial_number,
        )


@pytest.mark.integration
@pytest.mark.anyio
@pytest.mark.parametrize(
    ("coordinates", "expected_host", "expected_port"),
    [
        ({"host": "192.0.2.121"}, "192.0.2.121", 443),
        ({"port": 8443}, "192.0.2.120", 8443),
    ],
)
async def test_coordinate_update_rejects_different_hardware_serial(
    db_session: AsyncSession,
    coordinates: dict[str, object],
    expected_host: str,
    expected_port: int,
):
    device = await DeviceFactory.create(
        db_session,
        name=f"Coordinate verification {uuid.uuid4().hex[:6]}",
        host="192.0.2.120",
        api_token="coordinate-secret-token",
        serial_number="FGT-EXPECTED-001",
    )
    prober = IdentityProber("FGT-DIFFERENT-999")
    service = DeviceService(
        db=db_session,
        clients_api=ClientsAPI(db_session),
        prober=prober,
    )

    with pytest.raises(DeviceIdentityMismatchError):
        await service.update_device(
            device.id,
            DeviceUpdate(**coordinates),
        )

    await db_session.refresh(device)
    assert device.host == "192.0.2.120"
    assert device.port == 443
    assert prober.calls == [
        (
            expected_host,
            expected_port,
            "coordinate-secret-token",
        )
    ]


@pytest.mark.integration
@pytest.mark.anyio
async def test_coordinate_update_accepts_matching_serial(db_session: AsyncSession):
    device = await DeviceFactory.create(
        db_session,
        name=f"Coordinate match {uuid.uuid4().hex[:6]}",
        host="192.0.2.122",
        api_token="coordinate-secret-token",
        serial_number="FGT-MATCH-001",
    )
    service = DeviceService(
        db=db_session,
        clients_api=ClientsAPI(db_session),
        prober=IdentityProber("FGT-MATCH-001"),
        fetcher=AsyncMock(fetch_endpoints_data=AsyncMock(
            return_value={"system/interface": {"results": []}}
        )),
    )

    updated = await service.update_device(
        device.id,
        DeviceUpdate(host="192.0.2.123", port=8443),
    )

    assert updated.host == "192.0.2.123"
    assert updated.port == 8443
    assert updated.serial_number == "FGT-MATCH-001"
