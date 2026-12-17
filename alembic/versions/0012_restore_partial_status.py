"""Restore partial findings and their report totals.

Revision ID: 0012_restore_partial
Revises: 0011_remove_current_value
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0012_restore_partial"
down_revision: Union[str, None] = "0011_remove_current_value"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "hardening_audit_reports",
        sa.Column("total_partial", sa.Integer(), nullable=False, server_default="0"),
    )
    op.execute(
        "CREATE TYPE findingstatus_new AS ENUM "
        "('PASSED', 'PARTIAL', 'FAILED', 'NOT_APPLICABLE')"
    )
    op.execute(
        "ALTER TABLE hardening_audit_findings ALTER COLUMN status TYPE findingstatus_new "
        "USING (CASE WHEN status::text = 'FAILED' AND compliance_score >= 35 "
        "AND compliance_score < 100 THEN 'PARTIAL' ELSE status::text END)::findingstatus_new"
    )
    op.execute("DROP TYPE findingstatus")
    op.execute("ALTER TYPE findingstatus_new RENAME TO findingstatus")
    op.execute(
        "UPDATE hardening_audit_reports AS r SET "
        "total_partial = totals.partial, total_failed = totals.failed, score = totals.score "
        "FROM (SELECT report_id, "
        "COUNT(*) FILTER (WHERE status::text = 'PARTIAL') AS partial, "
        "COUNT(*) FILTER (WHERE status::text = 'FAILED') AS failed, "
        "COALESCE(ROUND(AVG(compliance_score) FILTER "
        "(WHERE status::text != 'NOT_APPLICABLE')::numeric, 2), 100)::float AS score "
        "FROM hardening_audit_findings GROUP BY report_id) AS totals "
        "WHERE totals.report_id = r.id"
    )


def downgrade() -> None:
    op.execute(
        "UPDATE hardening_audit_reports SET total_failed = total_failed + total_partial, "
        "score = CASE WHEN total_passed + total_failed + total_partial = 0 THEN 100 "
        "ELSE ROUND((100.0 * total_passed / "
        "(total_passed + total_failed + total_partial))::numeric, 2)::float END"
    )
    op.execute("CREATE TYPE findingstatus_old AS ENUM ('PASSED', 'FAILED', 'NOT_APPLICABLE')")
    op.execute(
        "ALTER TABLE hardening_audit_findings ALTER COLUMN status TYPE findingstatus_old "
        "USING (CASE WHEN status::text = 'PARTIAL' THEN 'FAILED' "
        "ELSE status::text END)::findingstatus_old"
    )
    op.execute("DROP TYPE findingstatus")
    op.execute("ALTER TYPE findingstatus_old RENAME TO findingstatus")
    op.drop_column("hardening_audit_reports", "total_partial")
