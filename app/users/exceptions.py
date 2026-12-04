"""Módulo de Excepciones del Dominio de Usuarios."""

from typing import Any
from app.core.exceptions import AppException, ConflictError, NotFoundError


class UserNotFoundError(NotFoundError):
    """Lanzada cuando un usuario no existe en la base de datos."""

    def __init__(
        self,
        message: str = "El usuario solicitado no fue encontrado.",
        details: Any | None = None,
    ):
        super().__init__(message=message, details=details)
        self.error_code = "USER_NOT_FOUND"


class UserAlreadyExistsError(ConflictError):
    """Lanzada cuando se intenta registrar un correo duplicado."""

    def __init__(
        self,
        message: str = "Ya existe un usuario registrado con este correo electrónico.",
        details: Any | None = None,
    ):
        super().__init__(message=message, details=details)
        self.error_code = "USER_ALREADY_EXISTS"


class RoleNotFoundError(NotFoundError):
    """Lanzada cuando uno o más roles solicitados no existen."""

    def __init__(
        self,
        message: str = "Uno o más roles solicitados no fueron encontrados.",
        details: Any | None = None,
    ):
        super().__init__(message=message, details=details)
        self.error_code = "ROLE_NOT_FOUND"


class ProtectedSystemRoleError(AppException):
    """Lanzada cuando se intenta administrar el rol reservado al sistema."""

    def __init__(
        self,
        message: str = "El rol SUPERADMINISTRADOR está reservado al bootstrap del sistema.",
        details: Any | None = None,
    ):
        super().__init__(
            message=message,
            status_code=400,
            error_code="PROTECTED_SYSTEM_ROLE",
            details=details,
        )


class LastActiveAdministratorError(AppException):
    """Lanzada cuando se intenta retirar el último administrador activo."""

    def __init__(
        self,
        message: str = "No se puede desactivar ni degradar al único administrador activo.",
        details: Any | None = None,
    ):
        super().__init__(
            message=message,
            status_code=400,
            error_code="LAST_ACTIVE_ADMINISTRATOR",
            details=details,
        )


class UserApprovalStateError(AppException):
    """Lanzada cuando una acción de aprobación no coincide con el estado actual."""

    def __init__(self, message: str):
        super().__init__(
            message=message,
            status_code=409,
            error_code="USER_APPROVAL_STATE_INVALID",
        )