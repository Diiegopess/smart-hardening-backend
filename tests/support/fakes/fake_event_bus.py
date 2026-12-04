from app.core.events.base import DomainEvent


class FakeEventBus:
    """Publicador en memoria compatible con IEventPublisher."""

    def __init__(self) -> None:
        self.events: list[DomainEvent] = []
        self.messages: list[tuple[str, DomainEvent]] = []

    async def publish(self, stream_or_topic: str, event: DomainEvent) -> str:
        self.events.append(event)
        self.messages.append((stream_or_topic, event))
        return f"memory-{len(self.messages)}"
