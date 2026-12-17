import asyncio
from unittest.mock import AsyncMock, Mock

import pytest

import app.main as main


@pytest.mark.smoke
@pytest.mark.asyncio
async def test_lifespan_initializes_and_closes_resources(monkeypatch):
    consumer = type(
        "FakeConsumer",
        (),
        {"start": AsyncMock(), "stop": AsyncMock()},
    )()
    init_db = AsyncMock()
    close_redis_pool = AsyncMock()
    register_seeders = Mock()
    register_subscribers = Mock()

    monkeypatch.setattr(main, "init_db", init_db)
    monkeypatch.setattr(main, "close_redis_pool", close_redis_pool)
    monkeypatch.setattr(main, "RedisStreamConsumer", lambda: consumer)
    monkeypatch.setattr(main, "_register_domain_seeders", register_seeders)
    monkeypatch.setattr(main, "_register_event_subscribers", register_subscribers)

    async with main.lifespan(main.app):
        await asyncio.sleep(0)

    register_seeders.assert_called_once_with()
    init_db.assert_awaited_once_with()
    register_subscribers.assert_called_once_with()
    consumer.start.assert_awaited_once_with()
    consumer.stop.assert_awaited_once_with()
    close_redis_pool.assert_awaited_once_with()


@pytest.mark.smoke
@pytest.mark.asyncio
async def test_lifespan_does_not_start_consumer_when_database_initialization_fails(
    monkeypatch,
):
    init_db = AsyncMock(side_effect=RuntimeError("database unavailable"))
    consumer_factory = AsyncMock()
    monkeypatch.setattr(main, "init_db", init_db)
    monkeypatch.setattr(main, "RedisStreamConsumer", consumer_factory)
    monkeypatch.setattr(main, "_register_domain_seeders", lambda: None)

    with pytest.raises(RuntimeError, match="database unavailable"):
        async with main.lifespan(main.app):
            pytest.fail("El lifespan no debe continuar si falla la inicialización de BD")

    init_db.assert_awaited_once_with()
    consumer_factory.assert_not_awaited()
