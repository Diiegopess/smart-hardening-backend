from unittest.mock import AsyncMock, Mock

import pytest

from app.core.events.base import DomainEvent
from app.infrastructure.brokers import factory as broker_factory
from app.infrastructure.brokers.redis_stream import RedisStreamPublisher
from app.infrastructure.cache import redis as redis_module
from app.infrastructure.db import database


class FakeAsyncContextManager:
    def __init__(self, value):
        self.value = value

    async def __aenter__(self):
        return self.value

    async def __aexit__(self, exc_type, exc, traceback):
        return False


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize("raise_error", [False, True])
async def test_database_dependency_closes_session_on_all_exit_paths(
    monkeypatch,
    raise_error,
):
    session = Mock()
    session.close = AsyncMock()
    monkeypatch.setattr(
        database,
        "AsyncSessionLocal",
        lambda: FakeAsyncContextManager(session),
    )
    generator = database.get_db()

    assert await anext(generator) is session
    if raise_error:
        with pytest.raises(RuntimeError, match="request failed"):
            await generator.athrow(RuntimeError("request failed"))
    else:
        await generator.aclose()

    session.close.assert_awaited_once_with()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_dependency_closes_client_after_consumer_finishes(monkeypatch):
    client = Mock()
    client.close = AsyncMock()
    monkeypatch.setattr(redis_module, "get_redis_client", lambda: client)
    generator = redis_module.get_redis()

    assert await anext(generator) is client
    await generator.aclose()

    client.close.assert_awaited_once_with()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_stream_publisher_serializes_event_and_decodes_bytes_id():
    redis_client = Mock()
    redis_client.xadd = AsyncMock(return_value=b"1710000000000-0")
    publisher = RedisStreamPublisher(redis_client)
    event = DomainEvent(
        event_type="test.created",
        payload={"resource": "device"},
    )

    message_id = await publisher.publish("test-events", event)

    assert message_id == "1710000000000-0"
    kwargs = redis_client.xadd.await_args.kwargs
    assert kwargs["name"] == "test-events"
    assert kwargs["maxlen"] == 100000
    assert kwargs["approximate"] is True
    assert kwargs["fields"]["event_id"] == event.event_id
    assert kwargs["fields"]["event_type"] == "test.created"
    assert kwargs["fields"]["payload"] == '{"resource": "device"}'
    assert '"correlation_id"' in kwargs["fields"]["metadata"]


@pytest.mark.unit
@pytest.mark.asyncio
async def test_redis_stream_publisher_propagates_broker_errors():
    redis_client = Mock()
    redis_client.xadd = AsyncMock(side_effect=OSError("redis unavailable"))
    publisher = RedisStreamPublisher(redis_client)

    with pytest.raises(OSError, match="redis unavailable"):
        await publisher.publish("test-events", DomainEvent(event_type="test.created"))


@pytest.mark.unit
def test_broker_factory_selects_redis_publisher(monkeypatch):
    redis_client = object()
    monkeypatch.setattr(broker_factory.settings, "BROKER_TYPE", "redis")
    monkeypatch.setattr(
        broker_factory,
        "get_redis_client",
        lambda: redis_client,
    )

    publisher = broker_factory.get_event_publisher()

    assert isinstance(publisher, RedisStreamPublisher)
    assert publisher.redis_client is redis_client


@pytest.mark.unit
def test_broker_factory_rejects_unsupported_broker(monkeypatch):
    monkeypatch.setattr(broker_factory.settings, "BROKER_TYPE", "unsupported")

    with pytest.raises(ValueError, match="UNSUPPORTED"):
        broker_factory.get_event_publisher()
