from app.infrastructure.email.message import OutgoingEmail
from app.infrastructure.email.provider import EmailProvider


class EmailService:
    """Provider-independent application service for sending emails."""

    def __init__(self, provider: EmailProvider):
        self.provider = provider

    async def send(self, message: OutgoingEmail) -> None:
        await self.provider.send(message)
