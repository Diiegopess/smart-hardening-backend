"""Persist structured evidence for audit findings.

Revision ID: 0009_audit_finding_details
Revises: 0008_normalize_audit_findings
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009_audit_finding_details"
down_revision: Union[str, None] = "0008_normalize_audit_findings"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "hardening_audit_findings",
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
        ),
    )


def downgrade() -> None:
    op.drop_column("hardening_audit_findings", "details")
