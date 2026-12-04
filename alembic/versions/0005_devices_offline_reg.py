"""Registro de dispositivos offline a partir de archivos de configuración (.conf).

Revision ID: 0005_devices_offline_reg
Revises: 0004_hardening_finding_partition

host/port pasan a ser opcionales y se agrega el origen del registro; los dispositivos
existentes quedan marcados como 'api' mediante el valor por defecto del servidor.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005_devices_offline_reg"
down_revision: Union[str, None] = "0004_hardening_finding_partition"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_ENUM_NAME = "device_registration_source_enum"


def upgrade() -> None:
    source_enum = postgresql.ENUM("api", "config_file", name=_ENUM_NAME)
    source_enum.create(op.get_bind(), checkfirst=True)
    op.add_column(
        "devices",
        sa.Column(
            "registration_source",
            postgresql.ENUM("api", "config_file", name=_ENUM_NAME, create_type=False),
            nullable=False,
            server_default="api",
        ),
    )
    op.alter_column("devices", "host", existing_type=sa.String(length=255), nullable=True)
    op.alter_column("devices", "port", existing_type=sa.Integer(), nullable=True)


def downgrade() -> None:
    op.execute(
        sa.text(
            "UPDATE devices SET host = 'offline-' || id::text WHERE host IS NULL"
        )
    )
    op.execute(sa.text("UPDATE devices SET port = 443 WHERE port IS NULL"))
    op.alter_column("devices", "port", existing_type=sa.Integer(), nullable=False)
    op.alter_column("devices", "host", existing_type=sa.String(length=255), nullable=False)
    op.drop_column("devices", "registration_source")
    postgresql.ENUM(name=_ENUM_NAME).drop(op.get_bind(), checkfirst=True)
