import uuid
from typing import Any
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import encrypt_secret
from app.devices.models import DeviceType, FortigateDevice, PlatformType


def create_device_model(**kwargs: Any) -> FortigateDevice:
    """Instancia un FortigateDevice puramente en memoria (ideal para tests unitarios sin BD)."""
    overrides = dict(kwargs)
    api_token = overrides.pop("api_token", "test-fortinet-api-token")
    suffix = uuid.uuid4().hex[:4]
    encrypted_api_token = overrides.pop(
        "encrypted_api_token", encrypt_secret(api_token)
    )
    os_version = overrides.pop(
        "fortios_version", overrides.pop("os_version", "7.2")
    )
    partitions_enabled = overrides.pop(
        "has_vdom_enabled", overrides.pop("has_partitions_enabled", True)
    )
    if "name" in overrides and overrides["name"] is None:
        overrides.pop("name")
    if "host" in overrides and overrides["host"] is None:
        overrides.pop("host")
    defaults = {
        "device_type": DeviceType.FORTIGATE,
        "platform_type": PlatformType.HARDWARE,
        "id": uuid.uuid4(),
        "name": f"FG-{suffix}",
        "host": f"10.254.{int(suffix[:2], 16)}.{int(suffix[2:], 16)}",
        "port": 443,
        "encrypted_api_token": encrypted_api_token,
        "os_version": os_version,
        "has_partitions_enabled": partitions_enabled,
        "is_active": True,
        "serial_number": f"FG100E{uuid.uuid4().hex[:8]}",
    }
    defaults.update(overrides)
    return FortigateDevice(**defaults)


class DeviceFactory:
    @staticmethod
    def build(**overrides: Any) -> FortigateDevice:
        return create_device_model(**overrides)

    @staticmethod
    async def create(
        db: AsyncSession,
        name: str | None = None,
        host: str | None = None,
        port: int = 443,
        has_vdom_enabled: bool = True,
        is_active: bool = True,
        **kwargs,
    ) -> FortigateDevice:
        """Crea y persiste un FortigateDevice en la BD de pruebas (para tests de integración)."""
        device = DeviceFactory.build(
            name=name,
            host=host,
            port=port,
            has_vdom_enabled=has_vdom_enabled,
            is_active=is_active,
            **kwargs,
        )
        db.add(device)
        await db.flush()
        return device