"""Estado habilitada/deshabilitada para perfiles y reglas de hardening.

Revision ID: 0002_hardening_is_enabled
Revises: 0001_initial_schema
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0002_hardening_is_enabled"
down_revision: Union[str, None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLES = ("hardening_rule_catalog", "hardening_profiles")


def upgrade() -> None:
    for table in _TABLES:
        op.add_column(
            table,
            sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        )


def downgrade() -> None:
    for table in _TABLES:
        op.drop_column(table, "is_enabled")
