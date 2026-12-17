"""Capacidades de hardware/API del dispositivo e inventario de interfaces.

Revision ID: 0006_device_hardware_interfaces
Revises: 0005_devices_offline_reg

Agrega platform_type, hardware_model, has_disk, max_vdoms y api_capabilities a
devices, y crea la tabla device_interfaces. Los dispositivos existentes quedan
como 'hardware' mediante el valor por defecto del servidor.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006_device_hardware_interfaces"
down_revision: Union[str, None] = "0005_devices_offline_reg"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_PLATFORM_ENUM = "platform_type_enum"
_INTERFACE_TYPE_ENUM = "interface_type_enum"
_INTERFACE_ROLE_ENUM = "interface_role_enum"

_PLATFORM_VALUES = ("hardware", "virtual")
_INTERFACE_TYPE_VALUES = ("physical", "hard_switch", "aggregate")
_INTERFACE_ROLE_VALUES = ("wan", "lan", "dmz", "undefined")


def upgrade() -> None:
    bind = op.get_bind()
    postgresql.ENUM(*_PLATFORM_VALUES, name=_PLATFORM_ENUM).create(bind, checkfirst=True)
    postgresql.ENUM(*_INTERFACE_TYPE_VALUES, name=_INTERFACE_TYPE_ENUM).create(bind, checkfirst=True)
    postgresql.ENUM(*_INTERFACE_ROLE_VALUES, name=_INTERFACE_ROLE_ENUM).create(bind, checkfirst=True)

    op.add_column(
        "devices",
        sa.Column(
            "platform_type",
            postgresql.ENUM(*_PLATFORM_VALUES, name=_PLATFORM_ENUM, create_type=False),
            nullable=False,
            server_default="hardware",
        ),
    )
    op.add_column("devices", sa.Column("hardware_model", sa.String(), nullable=True))
    op.add_column("devices", sa.Column("has_disk", sa.Boolean(), nullable=True))
    op.add_column("devices", sa.Column("max_vdoms", sa.Integer(), nullable=True))
    op.add_column(
        "devices",
        sa.Column("api_capabilities", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )

    op.create_table(
        "device_interfaces",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "device_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("devices.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "partition_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("device_partitions.id"),
            nullable=True,
        ),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column(
            "type",
            postgresql.ENUM(*_INTERFACE_TYPE_VALUES, name=_INTERFACE_TYPE_ENUM, create_type=False),
            nullable=False,
        ),
        sa.Column(
            "role",
            postgresql.ENUM(*_INTERFACE_ROLE_VALUES, name=_INTERFACE_ROLE_ENUM, create_type=False),
            nullable=False,
            server_default="undefined",
        ),
        sa.Column("is_management", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("device_id", "name", name="uq_device_interface_name"),
    )
    op.create_index("ix_device_interfaces_device_id", "device_interfaces", ["device_id"])
    op.create_index("ix_device_interfaces_partition_id", "device_interfaces", ["partition_id"])


def downgrade() -> None:
    op.drop_index("ix_device_interfaces_partition_id", table_name="device_interfaces")
    op.drop_index("ix_device_interfaces_device_id", table_name="device_interfaces")
    op.drop_table("device_interfaces")
    op.drop_column("devices", "api_capabilities")
    op.drop_column("devices", "max_vdoms")
    op.drop_column("devices", "has_disk")
    op.drop_column("devices", "hardware_model")
    op.drop_column("devices", "platform_type")
    bind = op.get_bind()
    postgresql.ENUM(name=_INTERFACE_ROLE_ENUM).drop(bind, checkfirst=True)
    postgresql.ENUM(name=_INTERFACE_TYPE_ENUM).drop(bind, checkfirst=True)
    postgresql.ENUM(name=_PLATFORM_ENUM).drop(bind, checkfirst=True)
