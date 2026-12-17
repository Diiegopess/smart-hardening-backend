"""Use the three deterministic finding states.

Revision ID: 0010_deterministic_status
Revises: 0009_audit_finding_details
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0010_deterministic_status"
down_revision: Union[str, None] = "0009_audit_finding_details"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute(
        "UPDATE hardening_audit_reports SET "
        "score = CASE WHEN total_passed + total_failed + total_partial = 0 THEN 100 "
        "ELSE ROUND((100.0 * total_passed / "
        "(total_passed + total_failed + total_partial))::numeric, 2)::float END, "
        "total_failed = total_failed + total_partial"
    )
    op.execute("CREATE TYPE findingstatus_new AS ENUM ('PASSED', 'FAILED', 'NOT_APPLICABLE')")
    op.execute(
        "ALTER TABLE hardening_audit_findings ALTER COLUMN status TYPE findingstatus_new "
        "USING (CASE WHEN status::text = 'PARTIAL' THEN 'FAILED' "
        "ELSE status::text END)::findingstatus_new"
    )
    op.execute("DROP TYPE findingstatus")
    op.execute("ALTER TYPE findingstatus_new RENAME TO findingstatus")
    op.drop_column("hardening_audit_reports", "total_partial")


def downgrade() -> None:
    op.add_column(
        "hardening_audit_reports",
        sa.Column("total_partial", sa.Integer(), nullable=False, server_default="0"),
    )
    op.execute(
        "CREATE TYPE findingstatus_old AS ENUM "
        "('PASSED', 'PARTIAL', 'FAILED', 'NOT_APPLICABLE')"
    )
    op.execute(
        "ALTER TABLE hardening_audit_findings ALTER COLUMN status TYPE findingstatus_old "
        "USING status::text::findingstatus_old"
    )
    op.execute("DROP TYPE findingstatus")
    op.execute("ALTER TYPE findingstatus_old RENAME TO findingstatus")
