from urllib.parse import quote

from app.core.config import settings
from app.infrastructure.email.message import OutgoingEmail


def build_password_reset_email(
    *,
    email: str,
    full_name: str | None,
    reset_token: str,
) -> OutgoingEmail:
    reset_url = (
        f"{settings.FRONTEND_URL.rstrip('/')}/reset-password"
        f"#token={quote(reset_token, safe='')}"
    )
    greeting = f"Hola {full_name}," if full_name else "Hola,"
    return OutgoingEmail(
        to=email,
        subject="Restablece tu contraseña de Smart Hardening",
        text_body=(
            f"{greeting}\n\n"
            "Recibimos una solicitud para cambiar la contraseña de tu cuenta. "
            "Para elegir una nueva, abre este enlace:\n\n"
            f"{reset_url}\n\n"
            f"El enlace vence en {settings.PASSWORD_RESET_TOKEN_EXPIRE_MINUTES} minutos. "
            "Si no solicitaste este cambio, ignora este mensaje."
        ),
    )
