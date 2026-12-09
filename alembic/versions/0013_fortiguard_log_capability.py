"""Add the FortiGuard logging capability to existing FortiGate snapshots.

Revision ID: 0013_fortiguard_log
Revises: 0012_restore_partial
"""

from typing import Sequence, Union

from alembic import op

revision: str = "0013_fortiguard_log"
down_revision: Union[str, None] = "0012_restore_partial"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute(
        """
        UPDATE devices
        SET api_capabilities = api_capabilities || jsonb_build_object(
            'log/fortiguard/setting',
            jsonb_build_object(
                'endpoint', 'cmdb/log.fortiguard/setting',
                'scope_context', 'chassis',
                'params', jsonb_build_object('include_default', '1')
            )
        )
        WHERE device_type = 'fortigate'
          AND jsonb_typeof(api_capabilities) = 'object'
          AND NOT (api_capabilities ? 'log/fortiguard/setting')
        """
    )


def downgrade() -> None:
    # Existing values cannot be distinguished from entries added by this migration.
    pass
