

import uuid
from unittest.mock import AsyncMock, MagicMock, patch
import pytest

from app.devices.exceptions import DeviceAlreadyExistsError, DeviceConnectionError
from app.clients.api import ClientsAPI
from app.devices.models import FortigateDevice, PlatformType
from app.devices.schemas import ConnectivityCheckResult, DeviceCreate
from app.devices.service import DeviceService
from tests.support.factories.device_factory import create_device_model
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider


@pytest.fixture
def device_service():
    mock_db = MagicMock()
    mock_db.commit = AsyncMock()
    mock_db.refresh = AsyncMock()
    mock_db.flush = AsyncMock()
    mock_db.delete = AsyncMock()
    mock_db.rollback = AsyncMock()
    mock_prober = AsyncMock()
    fetcher = AsyncMock()
    fetcher.fetch_endpoints_data.return_value = {
        "system/interface": {"results": []},
        "cmdb/system/vdom": {"results": [{"name": "root"}]},
    }
    service = DeviceService(
        db=mock_db,
        prober=mock_prober,
        clients_api=AsyncMock(spec=ClientsAPI),
        fetcher=fetcher,
        live_auditor=AsyncMock(audit_registered_device=AsyncMock(return_value=uuid.uuid4())),
    )
    service.repo = AsyncMock()
    service.repo.list_partitions.return_value = []
    service.clients_api = AsyncMock()
    service.publisher = AsyncMock()
    return service


@pytest.mark.anyio
async def test_create_device_success_with_successful_probe(device_service):
    """Verifica que al responder el prober, se capture el serial y se infiera VDOMs."""
    payload = DeviceCreate(
        name="FW-CORE-UNIT",
        host="10.0.0.1",
        port=443,
        api_token="valid_token_12345",
        fortios_version="7.4",
        has_vdom_enabled=False,
    )

    device_service.repo.get_by_host.return_value = None
    device_service.repo.get_by_serial_number.return_value = None
    device_service.prober.probe.return_value = ConnectivityCheckResult(
        is_reachable=True,
        serial_number="FG100E_PROBED_SERIAL",
        vdom_mode="multi-vdom",
    )

    created_dummy = create_device_model(
        name=payload.name,
        host=payload.host,
        port=payload.port,
        fortios_version=payload.fortios_version,
        serial_number="FG100E_PROBED_SERIAL",
        has_vdom_enabled=True,
    )
    device_service.repo.create.return_value = created_dummy

    result = await device_service.create_device(payload)

    assert result.serial_number == "FG100E_PROBED_SERIAL"
    assert result.has_partitions_enabled is True


@pytest.mark.anyio
async def test_registration_persists_observed_hardware_and_catalog_capabilities(device_service):
    payload = DeviceCreate(
        name="FW-VM-UNIT",
        host="192.0.2.1",
        api_token="valid_token_12345",
        platform_type=PlatformType.VIRTUAL,
        has_disk=True,
    )
    capabilities = FortinetSyntaxProvider().get_api_capabilities("7.4.2")
    device_service.repo.get_by_host.return_value = None
    device_service.repo.get_by_serial_number.return_value = None
    device_service.prober.probe.return_value = ConnectivityCheckResult(
        is_reachable=True,
        serial_number="FGVM02TM21000000",
        os_version="v7.4.2,build2571",
        hardware_model="FortiGate-VM",
        has_disk=False,
        max_vdoms=10,
        api_capabilities=capabilities,
        vdom_mode="standalone",
    )
    device_service.repo.create.side_effect = lambda device: device

    device = await device_service.create_device(payload)

    assert device.os_version == "7.4.2"
    assert device.hardware_model == "FortiGate-VM"
    assert device.platform_type is PlatformType.VIRTUAL
    assert device.has_disk is False
    assert device.max_vdoms == 10
    assert device.api_capabilities == capabilities
    assert device.api_capabilities["fabric/quarantine"]["endpoint"] == "cmdb/system/automation-stitch"


@pytest.mark.anyio
async def test_create_device_rejects_failed_probe(device_service):
    """No registra un firewall cuando el prober no puede verificar conectividad."""
    payload = DeviceCreate(
        name="FW-OFFLINE-UNIT",
        host="10.0.0.2",
        port=443,
        api_token="token_offline_123",
        fortios_version="7.2",
        has_vdom_enabled=False,
    )

    device_service.repo.get_by_host.return_value = None
    device_service.prober.probe.side_effect = TimeoutError("Connection timed out")

    with pytest.raises(DeviceConnectionError):
        await device_service.create_device(payload)

    device_service.repo.create.assert_not_awaited()


@pytest.mark.anyio
async def test_create_device_duplicate_host_raises_error(device_service):
    """No permite registrar dos dispositivos con la misma IP/Host."""
    payload = DeviceCreate(
        name="FW-DUPLICATE",
        host="10.0.0.1",
        port=443,
        api_token="valid_token_12345",
    )

    device_service.repo.get_by_host.return_value = create_device_model(host="10.0.0.1")

    with pytest.raises(DeviceAlreadyExistsError):
        await device_service.create_device(payload)

    device_service.repo.create.assert_not_awaited()


@pytest.mark.anyio
async def test_create_device_duplicate_serial_raises_error(device_service):
    """Un equipo ya registrado (mismo serial, p. ej. vía .conf) no puede volver a darse de alta en vivo."""
    payload = DeviceCreate(
        name="FW-OTHER-NAME",
        host="10.0.0.9",
        port=443,
        api_token="valid_token_12345",
    )
    device_service.repo.get_by_host.return_value = None
    device_service.prober.probe.return_value = ConnectivityCheckResult(
        is_reachable=True, serial_number="FGT60FTK22061709", vdom_mode="no-vdom"
    )
    device_service.repo.get_by_serial_number.return_value = create_device_model(
        serial_number="FGT60FTK22061709"
    )

    with pytest.raises(DeviceAlreadyExistsError):
        await device_service.create_device(payload)

    device_service.repo.create.assert_not_awaited()


@pytest.mark.anyio
async def test_test_existing_device_connectivity(device_service):
    """Valida que desencripte el token almacenado y consulte al prober."""
    target_id = uuid.uuid4()
    mock_device = create_device_model(
        id=target_id,
        host="10.10.10.1",
        port=8443,
        encrypted_api_token="token_encriptado_en_bd",
    )
    device_service.repo.get_by_id.return_value = mock_device

    device_service.prober.probe.return_value = ConnectivityCheckResult(
        is_reachable=True,
        status_code=200,
        latency_ms=12.5,
    )

    with patch("app.devices.service.decrypt_secret", return_value="token_plano_123"):
        result = await device_service.test_existing_device_connectivity(target_id)

    assert result.is_reachable is True
    assert result.status_code == 200
    device_service.prober.probe.assert_awaited_once_with(
        host="10.10.10.1",
        port=8443,
        api_token="token_plano_123",
    )