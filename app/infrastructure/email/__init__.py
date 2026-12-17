"""Provider-independent email service and message contracts."""

from app.infrastructure.email.message import OutgoingEmail
from app.infrastructure.email.service import EmailService

__all__ = ["EmailService", "OutgoingEmail"]
