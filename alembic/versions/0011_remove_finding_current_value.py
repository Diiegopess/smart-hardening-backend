"""Remove the redundant finding current value.

Revision ID: 0011_remove_current_value
Revises: 0010_deterministic_status
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0011_remove_current_value"
down_revision: Union[str, None] = "0010_deterministic_status"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.drop_column("hardening_audit_findings", "current_value")


def downgrade() -> None:
    op.add_column(
        "hardening_audit_findings",
        sa.Column("current_value", sa.Text(), nullable=True),
    )
