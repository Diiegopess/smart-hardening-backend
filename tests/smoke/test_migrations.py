import asyncio
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import text

from tests.conftest import test_async_engine


@pytest.mark.smoke
def test_migrations_upgrade_and_downgrade_are_repeatable(migrated_test_database):
    project_root = Path(__file__).resolve().parents[2]
    config = Config(str(project_root / "alembic.ini"))

    try:
        command.upgrade(config, "head")
        command.upgrade(config, "head")
        command.downgrade(config, "base")
        command.downgrade(config, "base")
        command.upgrade(config, "head")
        command.upgrade(config, "head")
    finally:
        command.upgrade(config, "head")

    expected_heads = set(ScriptDirectory.from_config(config).get_heads())
    assert expected_heads == {"0005_devices_offline_reg"}

    async def read_current_heads():
        async with test_async_engine.connect() as connection:
            result = await connection.execute(
                text("SELECT version_num FROM alembic_version")
            )
            return set(result.scalars().all())

    current_heads = asyncio.run(read_current_heads())

    assert current_heads == expected_heads
