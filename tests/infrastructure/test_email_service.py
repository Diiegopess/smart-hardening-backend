import pytest

from app.infrastructure.email import EmailService, OutgoingEmail


class RecordingEmailProvider:
    def __init__(self) -> None:
        self.messages: list[OutgoingEmail] = []

    async def send(self, message: OutgoingEmail) -> None:
        self.messages.append(message)


@pytest.mark.unit
@pytest.mark.anyio
async def test_email_service_delegates_delivery_to_configured_provider():
    provider = RecordingEmailProvider()
    service = EmailService(provider)
    message = OutgoingEmail(
        to="recipient@example.com",
        subject="Test notification",
        text_body="This is a reusable message.",
    )

    await service.send(message)

    assert provider.messages == [message]
