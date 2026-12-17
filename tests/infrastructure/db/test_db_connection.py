import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

@pytest.mark.integration
async def test_database_test_connection_and_rollback(db_session: AsyncSession):
    # Verifica que la conexiÃ³n al contenedor de test funciona
    result = await db_session.execute(text("SELECT current_database()"))
    current_db = result.scalar()
    
    assert current_db == "smart_hardening_test_db", (
        f"Se esperaba smart_hardening_test_db pero se conectó a {current_db}"
    )


@pytest.mark.integration
async def test_database_schema_is_at_alembic_head_with_audit_trigger(
    db_session: AsyncSession,
):
    revision = await db_session.scalar(text("SELECT version_num FROM alembic_version"))
    trigger_exists = await db_session.scalar(
        text(
            """
            SELECT EXISTS (
                SELECT 1
                FROM information_schema.triggers
                WHERE trigger_schema = 'public'
                  AND event_object_table = 'activity_logs'
                  AND trigger_name = 'activity_logs_immutable'
            )
            """
        )
    )

    assert revision == "0005_devices_offline_reg"
    assert trigger_exists is True