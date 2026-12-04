import pytest
from tests.support.factories.device_factory import create_device_model


def test_create_device_model_in_memory():
    """Valida que la factoría cree un modelo FortigateDevice válido en memoria."""
    device = create_device_model(name="FW-FACTORY-TEST", fortios_version="7.4")
    
    assert device.name == "FW-FACTORY-TEST"
    assert device.os_version == "7.4"
    assert device.id is not None
    assert device.serial_number.startswith("FG100E")