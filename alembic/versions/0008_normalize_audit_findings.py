"""Almacena procedencia de defaults y deriva la presentación desde el snapshot.

Revision ID: 0008_normalize_audit_findings
Revises: 0007_hardening_presentation
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0008_normalize_audit_findings"
down_revision: Union[str, None] = "0007_hardening_presentation"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLE = "hardening_audit_findings"
_PRESENTATION_COLUMNS = (
    "observed_summary",
    "compliance_criterion",
    "technical_evidence",
    "finding_explanation",
    "rationale",
    "remediation",
)


def upgrade() -> None:
    op.add_column(
        _TABLE,
        sa.Column(
            "defaulted_fields",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
    )
    for column in _PRESENTATION_COLUMNS:
        op.drop_column(_TABLE, column)


def downgrade() -> None:
    for column in _PRESENTATION_COLUMNS:
        op.add_column(_TABLE, sa.Column(column, sa.Text(), nullable=True))
    op.drop_column(_TABLE, "defaulted_fields")
