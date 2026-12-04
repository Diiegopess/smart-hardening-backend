from unittest.mock import AsyncMock

import pytest

from app.core.events.base import DomainEvent
from app.core.events.router import EventRouter


@pytest.mark.unit
def test_domain_events_receive_distinct_ids_and_correlation_ids():
    first = DomainEvent(event_type="test.created")
    second = DomainEvent(event_type="test.created")

    assert first.event_id != second.event_id
    assert first.metadata.correlation_id != second.metadata.correlation_id
    assert first.payload == {}


@pytest.mark.unit
@pytest.mark.asyncio
async def test_router_dispatches_global_and_specific_handlers_once_in_order():
    router = EventRouter()
    event = DomainEvent(event_type="test.created")
    global_handler = AsyncMock()
    specific_handler = AsyncMock()
    global_handler.__name__ = "global_handler"
    specific_handler.__name__ = "specific_handler"

    router.subscribe("*", global_handler)
    router.subscribe("test.created", global_handler)
    router.subscribe("test.created", specific_handler)

    await router.dispatch(event, db=None)

    assert global_handler.await_count == 1
    assert specific_handler.await_count == 1
    assert global_handler.await_args.args == (event, None)
    assert specific_handler.await_args.args == (event, None)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_router_stops_dispatch_and_propagates_handler_failure():
    router = EventRouter()
    event = DomainEvent(event_type="test.created")
    failing_handler = AsyncMock(side_effect=RuntimeError("handler failed"))
    later_handler = AsyncMock()
    failing_handler.__name__ = "failing_handler"
    later_handler.__name__ = "later_handler"
    router.subscribe("test.created", failing_handler)
    router.subscribe("test.created", later_handler)

    with pytest.raises(RuntimeError, match="handler failed"):
        await router.dispatch(event, db=None)

    failing_handler.assert_awaited_once_with(event, None)
    later_handler.assert_not_awaited()
