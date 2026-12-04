from app.infrastructure.email.service import EmailService
from app.infrastructure.email.smtp import SMTPEmailProvider


def get_email_service() -> EmailService:
    """Return the configured email service; providers can be replaced here."""
    return EmailService(provider=SMTPEmailProvider())
