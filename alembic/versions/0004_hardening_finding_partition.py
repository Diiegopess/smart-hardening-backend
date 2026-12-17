"""Partición por hallazgo para el reporte maestro unificado de auditoría integral.

Revision ID: 0004_hardening_finding_partition
Revises: 0003_hardening_hard_delete

Los hallazgos existentes de reportes por partición heredan la partición de su reporte.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004_hardening_finding_partition"
down_revision: Union[str, None] = "0003_hardening_hard_delete"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLE = "hardening_audit_findings"


def upgrade() -> None:
    op.add_column(_TABLE, sa.Column("partition_id", postgresql.UUID(as_uuid=True), nullable=True))
    op.add_column(_TABLE, sa.Column("partition_name", sa.String(length=100), nullable=True))
    op.create_foreign_key(
        "fk_hardening_audit_findings_partition_id",
        _TABLE,
        "device_partitions",
        ["partition_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(
        op.f("ix_hardening_audit_findings_partition_id"), _TABLE, ["partition_id"]
    )
    op.execute(
        sa.text(
            """
            UPDATE hardening_audit_findings AS f
            SET partition_id = r.partition_id, partition_name = p.name
            FROM hardening_audit_reports AS r
            LEFT JOIN device_partitions AS p ON p.id = r.partition_id
            WHERE f.report_id = r.id AND r.partition_id IS NOT NULL
            """
        )
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_hardening_audit_findings_partition_id"), table_name=_TABLE)
    op.drop_constraint("fk_hardening_audit_findings_partition_id", _TABLE, type_="foreignkey")
    op.drop_column(_TABLE, "partition_name")
    op.drop_column(_TABLE, "partition_id")
