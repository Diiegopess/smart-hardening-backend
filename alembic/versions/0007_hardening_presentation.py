"""Campos legibles para hallazgos de hardening.

Revision ID: 0007_hardening_presentation
Revises: 0006_device_hardware_interfaces
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0007_hardening_presentation"
down_revision: Union[str, None] = "0006_device_hardware_interfaces"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLE = "hardening_audit_findings"
_COLUMNS = (
    "observed_summary",
    "compliance_criterion",
    "technical_evidence",
    "finding_explanation",
    "rationale",
    "remediation",
)


def upgrade() -> None:
    for column in _COLUMNS:
        op.add_column(_TABLE, sa.Column(column, sa.Text(), nullable=True))

    op.execute(
        sa.text(
            """
            UPDATE hardening_audit_findings
            SET observed_summary = current_value,
                compliance_criterion = expected_value,
                technical_evidence = current_value,
                rationale = CASE
                    WHEN rule_snapshot ? 'rationale' THEN rule_snapshot->>'rationale'
                    WHEN rule_snapshot->'rule_spec' ? 'rationale'
                        THEN rule_snapshot->'rule_spec'->>'rationale'
                    WHEN rule_snapshot->'condition' ? 'rationale'
                        THEN rule_snapshot->'condition'->>'rationale'
                    ELSE NULL
                END,
                remediation = remediation_cmd
            WHERE observed_summary IS NULL
               OR compliance_criterion IS NULL
               OR technical_evidence IS NULL
            """
        )
    )


def downgrade() -> None:
    for column in reversed(_COLUMNS):
        op.drop_column(_TABLE, column)
