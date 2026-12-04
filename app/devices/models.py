"""
Modelos SQLAlchemy de dispositivos, capacidades e interfaces de red.
"""

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from sqlalchemy import Boolean, DateTime, Enum as SAEnum, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.infrastructure.db.database import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class PlatformType(str, Enum):
    HARDWARE = "hardware"
    VIRTUAL = "virtual"


class InterfaceType(str, Enum):
    PHYSICAL = "physical"
    HARD_SWITCH = "hard_switch"
    AGGREGATE = "aggregate"


class InterfaceRole(str, Enum):
    WAN = "wan"
    LAN = "lan"
    DMZ = "dmz"
    UNDEFINED = "undefined"


class DeviceType(str, Enum):
    FORTIGATE = "fortigate"
    FORTIANALYZER = "fortianalyzer"
    FORTIAUTHENTICATOR = "fortiauthenticator"


class DeviceRegistrationSource(str, Enum):
    """Origen del registro: API en vivo o archivo de configuración (.conf) offline."""
    API = "api"
    CONFIG_FILE = "config_file"


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    name: Mapped[str] = mapped_column(String(150), nullable=False, index=True)
    # Nulos solo para dispositivos registrados desde archivo (.conf) sin coordenadas de gestión.
    host: Mapped[str | None] = mapped_column(String(255), nullable=True, unique=True, index=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    registration_source: Mapped[DeviceRegistrationSource] = mapped_column(
        SAEnum(
            DeviceRegistrationSource,
            name="device_registration_source_enum",
            values_callable=lambda v: [x.value for x in v],
        ),
        default=DeviceRegistrationSource.API,
        server_default=DeviceRegistrationSource.API.value,
        nullable=False,
    )

    # Credenciales cifradas
    encrypted_api_token: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Metadatos del dispositivo físico/instancia
    device_type: Mapped[DeviceType] = mapped_column(
        SAEnum(
            DeviceType,
            name="device_type_enum",
            values_callable=lambda v: [x.value for x in v],
        ),
        default=DeviceType.FORTIGATE,
        nullable=False,
    )
    platform_type: Mapped[PlatformType] = mapped_column(
        SAEnum(
            PlatformType,
            name="platform_type_enum",
            values_callable=lambda values: [value.value for value in values],
        ),
        default=PlatformType.HARDWARE,
        nullable=False,
    )
    hardware_model: Mapped[str | None] = mapped_column(String, nullable=True)
    has_disk: Mapped[bool | None] = mapped_column(
        Boolean, nullable=True, default=None
    )
    max_vdoms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    api_capabilities: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB, nullable=True
    )
    os_version: Mapped[str] = mapped_column(
        "fortios_version", String(20), default="7.2", nullable=False
    )
    serial_number: Mapped[str | None] = mapped_column(
        String(100), unique=True, index=True, nullable=True
    )
    has_partitions_enabled: Mapped[bool] = mapped_column(
        "has_vdom_enabled", Boolean, default=False, nullable=False
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    partitions: Mapped[list["DevicePartition"]] = relationship(
        "DevicePartition",
        back_populates="device",
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    interfaces: Mapped[list["DeviceInterface"]] = relationship(
        "DeviceInterface",
        back_populates="device",
        cascade="all, delete-orphan",
        lazy="selectin",
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class PartitionKind(str, Enum):
    VDOM = "vdom"
    ADOM = "adom"
    SYSTEM = "system"
    DEFAULT = "default"


class DevicePartition(Base):
    __tablename__ = "device_partitions"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    device_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("devices.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    client_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("clients.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    kind: Mapped[PartitionKind] = mapped_column(
        SAEnum(
            PartitionKind,
            name="partitionkind",
            values_callable=lambda values: [value.value for value in values],
        ),
        default=PartitionKind.VDOM,
        nullable=False,
    )
    is_root: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    device: Mapped["Device"] = relationship("Device", back_populates="partitions")
    interfaces: Mapped[list["DeviceInterface"]] = relationship(
        "DeviceInterface", back_populates="partition"
    )

    __table_args__ = (
        UniqueConstraint(
            "device_id",
            "kind",
            "name",
            name="uq_device_partition_kind_name",
        ),
    )


class DeviceInterface(Base):
    __tablename__ = "device_interfaces"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    device_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("devices.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    partition_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("device_partitions.id"),
        nullable=True,
        index=True,
    )
    name: Mapped[str] = mapped_column(String, nullable=False)
    type: Mapped[InterfaceType] = mapped_column(
        SAEnum(
            InterfaceType,
            name="interface_type_enum",
            values_callable=lambda values: [value.value for value in values],
        ),
        nullable=False,
    )
    role: Mapped[InterfaceRole] = mapped_column(
        SAEnum(
            InterfaceRole,
            name="interface_role_enum",
            values_callable=lambda values: [value.value for value in values],
        ),
        default=InterfaceRole.UNDEFINED,
        nullable=False,
    )
    is_management: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    last_synced_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    device: Mapped["Device"] = relationship("Device", back_populates="interfaces")
    partition: Mapped["DevicePartition | None"] = relationship(
        "DevicePartition", back_populates="interfaces"
    )

    __table_args__ = (
        UniqueConstraint("device_id", "name", name="uq_device_interface_name"),
    )


FortigateDevice = Device