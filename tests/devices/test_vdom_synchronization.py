import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.clients.api import ClientsAPI
from app.core.security import decrypt_secret
from app.devices.models import DevicePartition, PartitionKind
from app.devices.schemas import DevicePartitionSyncResult
from app.devices.service import DeviceService
from tests.support.factories.device_factory import DeviceFactory


class FakeCMDBResponse:
    def raise_for_status(self) -> None:
        return None

    @staticmethod
    def json() -> dict:
        return {
            "http_method": "GET",
            "results": [
                {"name": "root"},
                {"name": "corporate"},
                {"name": "guest"},
            ],
        }


class FakeCMDBClient:
    requested_url: str | None = None
    requested_headers: dict[str, str] | None = None

    def __init__(self, **_kwargs) -> None:
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return None

    async def get(self, url: str, headers: dict[str, str]):
        type(self).requested_url = url
        type(self).requested_headers = headers
        return FakeCMDBResponse()


@pytest.mark.integration
@pytest.mark.anyio
async def test_sync_partitions_from_fake_fortios_cmdb(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
):
    device = await DeviceFactory.create(
        db_session,
        name="CMDB sync firewall",
        host="192.0.2.111",
        api_token="cmdb-secret-token",
        has_vdom_enabled=True,
    )
    db_session.add(
        DevicePartition(
            device_id=device.id,
            name="root",
            kind=PartitionKind.VDOM,
            is_root=True,
            is_active=True,
        )
    )
    await db_session.flush()
    monkeypatch.setattr("app.devices.service.httpx.AsyncClient", FakeCMDBClient)

    result = await DeviceService(
        db=db_session,
        clients_api=ClientsAPI(db_session),
    ).sync_device_partitions(device.id)

    partitions = list(
        (
            await db_session.scalars(
                select(DevicePartition)
                .where(DevicePartition.device_id == device.id)
                .order_by(DevicePartition.name)
            )
        ).all()
    )
    assert isinstance(result, DevicePartitionSyncResult)
    assert result.total_found == 3
    assert result.created == 2
    assert result.unchanged == 1
    assert {partition.name for partition in partitions} == {
        "root",
        "corporate",
        "guest",
    }
    assert next(partition for partition in partitions if partition.name == "root").is_root
    assert all(partition.kind is PartitionKind.VDOM for partition in partitions)
    assert FakeCMDBClient.requested_url == (
        "https://192.0.2.111:443/api/v2/cmdb/system/vdom"
    )
    assert FakeCMDBClient.requested_headers == {
        "Authorization": f"Bearer {decrypt_secret(device.encrypted_api_token)}",
        "Accept": "application/json",
    }
