"""Move the shared catalog to profile-owned UUID rules and preserve audit data.

Revision ID: 0003_hardening_hard_delete
Revises: 0002_hardening_is_enabled

Requires PostgreSQL 13+ (built-in gen_random_uuid). Profiles already have UUID
primary keys in 0002. Shared rules are copied once per owning profile. Catalog
rules without owners are not retained as executable rules; audited copies remain
in finding snapshots. Existing soft-deleted profiles become ordinary profiles.

Downgrade restores the 0002 schema, not deleted records or old activation flags.
It refuses incompatible definitions sharing a code, or findings without a usable
rule snapshot. Snapshots must contain the complete rule metadata, as populated
here, for a lossless reconstruction of surviving audit references.

Deploy together with the new models/services; the old ORM is not compatible.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_hardening_hard_delete"
down_revision: Union[str, None] = "0002_hardening_is_enabled"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _replace_fk(
    table: str,
    column: str,
    target: str,
    name: str,
    ondelete: str,
) -> None:
    # Resolve actual constraint names, including customized names from old installs.
    op.execute(
        sa.text(
            f"""
            DO $$
            DECLARE fk record;
            BEGIN
                FOR fk IN
                    SELECT c.conname
                    FROM pg_constraint c
                    JOIN pg_attribute a
                      ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
                    WHERE c.conrelid = '{table}'::regclass
                      AND c.contype = 'f'
                      AND cardinality(c.conkey) = 1
                      AND a.attname = '{column}'
                LOOP
                    EXECUTE format(
                        'ALTER TABLE %I DROP CONSTRAINT %I',
                        '{table}', fk.conname
                    );
                END LOOP;
            END $$;
            """
        )
    )
    op.create_foreign_key(
        name, table, target, [column], ["id"], ondelete=ondelete
    )


def upgrade() -> None:
    op.alter_column(
        "hardening_profiles",
        "id",
        existing_type=postgresql.UUID(as_uuid=True),
        server_default=sa.text("gen_random_uuid()"),
    )
    op.create_table(
        "hardening_rules",
        sa.Column(
            "id", postgresql.UUID(as_uuid=True),
            primary_key=True, server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "profile_id", postgresql.UUID(as_uuid=True),
            sa.ForeignKey(
                "hardening_profiles.id",
                name="fk_hardening_rules_profile_id",
                ondelete="CASCADE",
            ),
            nullable=False,
        ),
        sa.Column("code", sa.String(50), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("category", sa.String(100), nullable=False),
        sa.Column("standard", sa.String(50), nullable=False),
        sa.Column("target_platform", sa.String(50), nullable=False),
        sa.Column(
            "default_severity",
            postgresql.ENUM(name="ruleseverity", create_type=False),
            nullable=False,
        ),
        sa.Column(
            "scope", postgresql.ENUM(name="rulescope", create_type=False),
            nullable=False,
        ),
        sa.Column(
            "is_enabled", sa.Boolean(), nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("target_entity", sa.String(100), nullable=False),
        sa.Column(
            "compatibility", postgresql.JSONB(), nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("rule_spec", postgresql.JSONB(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint(
            "profile_id", "code", name="uq_hardening_rules_profile_code"
        ),
    )
    for column in (
        "profile_id", "category", "standard", "target_platform",
        "scope", "target_entity",
    ):
        op.create_index(
            f"ix_hardening_rules_{column}", "hardening_rules", [column]
        )

    op.add_column(
        "hardening_audit_reports",
        sa.Column("profile_snapshot", postgresql.JSONB(), nullable=True),
    )
    op.add_column(
        "hardening_audit_findings",
        sa.Column("rule_snapshot", postgresql.JSONB(), nullable=True),
    )
    op.add_column(
        "hardening_audit_findings",
        sa.Column(
            "scope", postgresql.ENUM(name="rulescope", create_type=False),
            nullable=True,
        ),
    )
    op.execute(
        """
        UPDATE hardening_audit_reports a
        SET profile_snapshot = to_jsonb(p) - 'is_active'
        FROM hardening_profiles p WHERE a.profile_id = p.id
        """
    )
    op.execute(
        """
        UPDATE hardening_audit_findings f
        SET rule_snapshot = to_jsonb(c), scope = c.scope
        FROM hardening_rule_catalog c WHERE f.rule_id = c.id
        """
    )
    op.execute(
        """
        INSERT INTO hardening_rules (
            profile_id, code, name, description, category, standard,
            target_platform, default_severity, scope, is_enabled,
            target_entity, compatibility, rule_spec, created_at
        )
        SELECT a.profile_id, c.id, c.name, c.description, c.category,
               c.standard, c.target_platform, c.default_severity, c.scope,
               c.is_enabled AND c.is_active, c.target_entity,
               c.compatibility, c.rule_spec, c.created_at
        FROM hardening_profile_rules a
        JOIN hardening_rule_catalog c ON c.id = a.rule_id
        """
    )
    # Keep the legacy FK until all findings have been mapped to their owning rule.
    op.add_column(
        "hardening_audit_findings",
        sa.Column("new_rule_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.execute(
        """
        UPDATE hardening_audit_findings f
        SET new_rule_id = r.id
        FROM hardening_audit_reports a, hardening_rules r
        WHERE f.report_id = a.id
          AND r.profile_id = a.profile_id AND r.code = f.rule_id
        """
    )
    op.drop_column("hardening_audit_findings", "rule_id")
    op.alter_column(
        "hardening_audit_findings", "new_rule_id", new_column_name="rule_id"
    )
    op.create_foreign_key(
        "fk_hardening_audit_findings_rule_id",
        "hardening_audit_findings", "hardening_rules",
        ["rule_id"], ["id"], ondelete="SET NULL",
    )
    op.create_index(
        "ix_hardening_audit_findings_rule_id",
        "hardening_audit_findings", ["rule_id"],
    )
    for column in ("rule_snapshot", "scope"):
        op.alter_column("hardening_audit_findings", column, nullable=False)

    op.alter_column("hardening_audit_reports", "profile_id", nullable=True)
    _replace_fk(
        "hardening_audit_reports", "profile_id", "hardening_profiles",
        "fk_hardening_audit_reports_profile_id", "SET NULL",
    )
    op.create_index(
        "ix_hardening_audit_reports_profile_id",
        "hardening_audit_reports", ["profile_id"],
    )
    op.drop_table("hardening_profile_rules")
    op.drop_table("hardening_rule_catalog")
    op.drop_column("hardening_profiles", "is_active")


def downgrade() -> None:
    op.create_table(
        "hardening_rule_catalog",
        sa.Column("id", sa.String(50), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("category", sa.String(100), nullable=False),
        sa.Column("standard", sa.String(50), nullable=False),
        sa.Column(
            "target_platform", sa.String(50), nullable=False,
            server_default="fortigate",
        ),
        sa.Column(
            "default_severity",
            postgresql.ENUM(name="ruleseverity", create_type=False),
            nullable=False,
        ),
        sa.Column(
            "scope", postgresql.ENUM(name="rulescope", create_type=False),
            nullable=False, server_default="VDOM",
        ),
        sa.Column(
            "is_active", sa.Boolean(), nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "is_enabled", sa.Boolean(), nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("target_entity", sa.String(100), nullable=False),
        sa.Column(
            "compatibility", postgresql.JSONB(), nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("rule_spec", postgresql.JSONB(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False,
            server_default=sa.func.now(),
        ),
    )
    for column in (
        "category", "standard", "scope", "target_platform", "target_entity",
    ):
        op.create_index(
            f"ix_hardening_rule_catalog_{column}",
            "hardening_rule_catalog", [column],
        )

    # Normalize both old snapshots (text id) and new snapshots (UUID id + code).
    op.execute(
        """
        CREATE TEMP TABLE hardening_catalog_restore ON COMMIT DROP AS
        SELECT jsonb_populate_record(
            NULL::hardening_rule_catalog,
            (payload - 'id' - 'code' - 'profile_id' - 'is_active')
            || jsonb_build_object(
                'id', COALESCE(payload->>'code', payload->>'id'),
                'is_active', true,
                'is_enabled',
                    COALESCE((payload->>'is_enabled')::boolean, true)
                    AND COALESCE((payload->>'is_active')::boolean, true)
            )
        ) AS entry
        FROM (
            SELECT to_jsonb(r) AS payload FROM hardening_rules r
            UNION ALL
            SELECT rule_snapshot FROM hardening_audit_findings
        ) source
        """
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM hardening_catalog_restore
                GROUP BY (entry).id
                HAVING count(DISTINCT to_jsonb(entry)) > 1
            ) THEN
                RAISE EXCEPTION
                    'Cannot downgrade: incompatible rule definitions share a code';
            END IF;
        END $$;
        """
    )
    op.execute(
        """
        INSERT INTO hardening_rule_catalog
        SELECT DISTINCT (entry).* FROM hardening_catalog_restore
        """
    )
    # Alembic may run further downgrades in this transaction; the temp table
    # depends on the catalog row type and would block dropping it.
    op.execute("DROP TABLE hardening_catalog_restore")
    op.create_table(
        "hardening_profile_rules",
        sa.Column(
            "profile_id", postgresql.UUID(as_uuid=True),
            sa.ForeignKey("hardening_profiles.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "rule_id", sa.String(50),
            sa.ForeignKey("hardening_rule_catalog.id", ondelete="CASCADE"),
            primary_key=True,
        ),
    )
    op.execute(
        """
        INSERT INTO hardening_profile_rules (profile_id, rule_id)
        SELECT profile_id, code FROM hardening_rules
        """
    )
    op.add_column(
        "hardening_audit_findings",
        sa.Column("legacy_rule_id", sa.String(50), nullable=True),
    )
    op.execute(
        """
        UPDATE hardening_audit_findings
        SET legacy_rule_id = COALESCE(
            rule_snapshot->>'code', rule_snapshot->>'id'
        )
        """
    )
    op.drop_column("hardening_audit_findings", "rule_id")
    op.alter_column(
        "hardening_audit_findings", "legacy_rule_id",
        new_column_name="rule_id", nullable=False,
    )
    op.create_foreign_key(
        "hardening_audit_findings_rule_id_fkey",
        "hardening_audit_findings", "hardening_rule_catalog",
        ["rule_id"], ["id"], ondelete="CASCADE",
    )
    op.create_index(
        "ix_hardening_audit_findings_rule_id",
        "hardening_audit_findings", ["rule_id"],
    )
    op.drop_column("hardening_audit_findings", "scope")
    op.drop_column("hardening_audit_findings", "rule_snapshot")
    op.drop_column("hardening_audit_reports", "profile_snapshot")
    op.drop_index(
        "ix_hardening_audit_reports_profile_id",
        table_name="hardening_audit_reports",
    )
    _replace_fk(
        "hardening_audit_reports", "profile_id", "hardening_profiles",
        "hardening_audit_reports_profile_id_fkey", "SET NULL",
    )
    op.drop_table("hardening_rules")
    op.add_column(
        "hardening_profiles",
        sa.Column(
            "is_active", sa.Boolean(), nullable=False,
            server_default=sa.text("true"),
        ),
    )
    op.alter_column(
        "hardening_profiles", "id",
        existing_type=postgresql.UUID(as_uuid=True),
        server_default=None,
    )
