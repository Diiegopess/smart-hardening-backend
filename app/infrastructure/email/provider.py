from typing import Protocol

from app.infrastructure.email.message import OutgoingEmail


class EmailProvider(Protocol):
    async def send(self, message: OutgoingEmail) -> None:
        """Deliver one email using a concrete provider."""
