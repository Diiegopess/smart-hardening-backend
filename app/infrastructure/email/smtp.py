import asyncio
from email.message import EmailMessage as MIMEEmailMessage
from smtplib import SMTP, SMTPRecipientsRefused, SMTP_SSL

from app.core.config import settings
from app.infrastructure.email.message import OutgoingEmail


class SMTPEmailProvider:
    """SMTP adapter implementing the provider-independent email contract."""

    async def send(self, message: OutgoingEmail) -> None:
        await asyncio.to_thread(self._send_sync, message)

    @staticmethod
    def _deliver(smtp: SMTP | SMTP_SSL, message: MIMEEmailMessage) -> None:
        refused = smtp.send_message(message)
        if refused:
            raise SMTPRecipientsRefused(refused)

    @classmethod
    def _send_sync(cls, outgoing: OutgoingEmail) -> None:
        if not settings.SMTP_HOST or not settings.SMTP_FROM_EMAIL:
            raise RuntimeError(
                "SMTP_HOST y SMTP_FROM_EMAIL deben estar configurados para enviar correo."
            )
        if settings.SMTP_USE_SSL and settings.SMTP_USE_STARTTLS:
            raise ValueError(
                "SMTP_USE_SSL y SMTP_USE_STARTTLS no pueden estar activos a la vez."
            )

        message = MIMEEmailMessage()
        message["Subject"] = outgoing.subject
        message["From"] = settings.SMTP_FROM_EMAIL
        message["To"] = outgoing.to
        message.set_content(outgoing.text_body)
        if outgoing.html_body:
            message.add_alternative(outgoing.html_body, subtype="html")

        if settings.SMTP_USE_SSL:
            with SMTP_SSL(settings.SMTP_HOST, settings.SMTP_PORT, timeout=20) as smtp:
                if settings.SMTP_USERNAME:
                    smtp.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
                cls._deliver(smtp, message)
            return

        with SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=20) as smtp:
            if settings.SMTP_USE_STARTTLS:
                smtp.starttls()
                smtp.ehlo()
            if settings.SMTP_USERNAME:
                smtp.login(settings.SMTP_USERNAME, settings.SMTP_PASSWORD)
            cls._deliver(smtp, message)
