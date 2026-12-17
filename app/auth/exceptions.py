"""Módulo de Excepciones del Dominio de Autenticación.

Define las excepciones específicas para los flujos de login local, JWT y Google OAuth.
"""

from typing import Any
from app.core.exceptions import (
    AppException,
    ConflictError,
    ForbiddenError,
    UnauthorizedError,
)


class InvalidCredentialsError(UnauthorizedError):
    """Lanzada cuando las credenciales ingresadas son incorrectas."""

    def __init__(
        self,
        message: str = "Correo electrónico o contraseña incorrectos.",
        details: Any | None = None,
    ):
        super().__init__(message=message, details=details)
        self.error_code = "INVALID_CREDENTIALS"


class InactiveUserError(ForbiddenError):
    """Lanzada cuando el usuario intenta autenticarse pero su cuenta está deshabilitada."""

    def __init__(
        self,
        message: str = "La cuenta se encuentra inactiva o suspendida.",
        details: Any | None = None,
    ):
        super().__init__(message=message, details=details)
        self.error_code = "USER_INACTIVE"


class InvalidTokenError(UnauthorizedError):
    """Lanzada cuando el JWT de la aplicación es inválido, malformado o expiró."""

    def __init__(
        self,
        message: str = "El token de autenticación es inválido o ha expirado.",
        details: Any | None = None,
    ):
        super().__init__(message=message, details=details)
        self.error_code = "INVALID_TOKEN"


class InvalidGoogleTokenError(UnauthorizedError):
    """Lanzada cuando el ID Token de Google no es válido o expiró."""

    def __init__(
        self,
        message: str = (
            "El token de Google es inválido, ha expirado o no se pudo verificar."
        ),
        details: Any | None = None,
    ):
        super().__init__(message=message, details=details)
        self.error_code = "INVALID_GOOGLE_TOKEN"


class GoogleAuthUnavailableError(AppException):
    """No se pudieron obtener los certificados necesarios para validar Google."""

    def __init__(self):
        super().__init__(
            message=(
                "El inicio de sesión con Google no está disponible temporalmente. "
                "Inténtalo nuevamente en unos momentos."
            ),
            status_code=503,
            error_code="GOOGLE_AUTH_UNAVAILABLE",
        )


class GoogleDomainNotAllowedError(ForbiddenError):
    """Lanzada cuando el correo verificado no pertenece al dominio corporativo."""

    def __init__(
        self,
        message: str = "El inicio de sesión requiere un correo del dominio corporativo autorizado.",
        details: Any | None = None,
    ):
        super().__init__(message=message, details=details)
        self.error_code = "GOOGLE_DOMAIN_NOT_ALLOWED"


class UserApprovalPendingError(ForbiddenError):
    """Lanzada cuando una cuenta deshabilitada todavía requiere aprobación."""

    def __init__(
        self,
        message: str = (
            "Tu cuenta está pendiente de aprobación por un administrador. "
            "Podrás iniciar sesión cuando sea aprobada."
        ),
        details: Any | None = None,
    ):
        super().__init__(message=message, details=details)
        self.error_code = "USER_APPROVAL_PENDING"


class GoogleApprovalPendingError(UserApprovalPendingError):
    """Compatibilidad con el error anterior del flujo de registro Google."""


class PasswordAlreadyConfiguredError(ConflictError):
    """Lanzada si se intenta reemplazar una contraseña ya configurada."""

    def __init__(
        self,
        message: str = "La cuenta ya tiene una contraseña configurada.",
        details: Any | None = None,
    ):
        super().__init__(message=message, details=details)
        self.error_code = "PASSWORD_ALREADY_CONFIGURED"


class InvalidCaptchaError(ForbiddenError):
    """El token reCAPTCHA es inválido o no supera el umbral configurado."""

    def __init__(self):
        super().__init__(
            message="No se pudo validar el CAPTCHA. Inténtalo nuevamente."
        )
        self.error_code = "INVALID_CAPTCHA"


class CaptchaUnavailableError(AppException):
    """La verificación de reCAPTCHA no está configurada o no está disponible."""

    def __init__(self):
        super().__init__(
            message="La recuperación de contraseña no está disponible temporalmente.",
            status_code=503,
            error_code="CAPTCHA_UNAVAILABLE",
        )