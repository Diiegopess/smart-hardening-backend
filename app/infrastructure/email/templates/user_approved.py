from app.infrastructure.email.message import OutgoingEmail


def build_user_approved_email(
    *,
    email: str,
    full_name: str | None,
) -> OutgoingEmail:
    greeting = f"Hola {full_name}," if full_name else "Hola,"
    return OutgoingEmail(
        to=email,
        subject="Tu cuenta de Smart Hardening fue aprobada",
        text_body=(
            f"{greeting}\n\n"
            "Un administrador aprobó tu cuenta de Smart Hardening. "
            "Ya puedes iniciar sesión y acceder a la plataforma."
        ),
    )
