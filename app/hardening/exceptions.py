"""Excepciones de Dominio de Hardening."""

from typing import Any
from fastapi import status

from app.core.exceptions import AppException, ConflictError, ForbiddenError, NotFoundError


class HardeningException(AppException):
    """Excepción base para errores específicos del dominio de Hardening."""

    def __init__(
        self,
        message: str = "Error en el servicio de Hardening.",
        status_code: int = status.HTTP_400_BAD_REQUEST,
        error_code: str = "HARDENING_ERROR",
        details: Any | None = None,
    ):
        super().__init__(
            message=message,
            status_code=status_code,
            error_code=error_code,
            details=details,
        )


class ProfileNotFoundException(NotFoundError):
    """Lanzada cuando un perfil de hardening no existe (HTTP 404)."""

    def __init__(self, profile_id: str):
        super().__init__(
            message=f"El perfil de hardening con ID '{profile_id}' no fue encontrado.",
            details={"profile_id": profile_id},
        )


class RuleNotFoundException(NotFoundError):
    """Lanzada cuando una regla del catálogo no existe (HTTP 404)."""

    def __init__(self, rule_id: str):
        super().__init__(
            message=f"La regla '{rule_id}' no existe en el catálogo maestro.",
            details={"rule_id": rule_id},
        )


class ReportNotFoundException(NotFoundError):
    """Lanzada cuando un reporte de auditoría no existe (HTTP 404)."""

    def __init__(self, report_id: str | None = None, *, device_id: str | None = None):
        if device_id is not None and report_id is None:
            super().__init__(
                message=f"No existe ningún snapshot de hardening guardado para el dispositivo '{device_id}'.",
                details={"device_id": device_id},
            )
            return
        super().__init__(
            message=f"El reporte de auditoría con ID '{report_id}' no fue encontrado.",
            details={"report_id": report_id},
        )


class InvalidExecutionPayloadException(HardeningException):
    """Lanzada cuando el payload para una auditoría es inválido (HTTP 422)."""

    def __init__(self, message: str, details: Any | None = None):
        super().__init__(
            message=message,
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            error_code="INVALID_AUDIT_PAYLOAD",
            details=details,
        )


class AuditAlreadyRunningException(ConflictError):
    """Lanzada cuando el mismo dispositivo ya tiene una auditoría en ejecución."""

    def __init__(self, device_id: str):
        super().__init__(
            message="Ya existe una auditoría en vivo en curso para este dispositivo.",
            details={"device_id": device_id},
        )


class AuditCollectionException(HardeningException):
    """Fallo de consulta al firewall, distinto de la autenticacion de la API local."""

    def __init__(self, vdom: str, upstream_status: int | None = None):
        message = f"No se pudo obtener la configuracion del firewall para '{vdom}'."
        if upstream_status in (401, 403):
            message += " Verifique el token de FortiGate y sus permisos sobre la VDOM."
        super().__init__(
            message=message,
            status_code=status.HTTP_502_BAD_GATEWAY,
            error_code="AUDIT_COLLECTION_FAILED",
            details={"vdom": vdom, "upstream_status": upstream_status},
        )


class ConfigParsingError(HardeningException):
    """Lanzada cuando la configuración CLI del equipo no se puede procesar (HTTP 422)."""

    def __init__(self, reason: str):
        super().__init__(
            message=f"Error al procesar el archivo de configuración: {reason}",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            error_code="CONFIG_PARSING_FAILED",
            details={"reason": reason},
        )


class BackupDeviceMismatchException(HardeningException):
    """El backup cargado pertenece a otro equipo (serial distinto al del dispositivo registrado)."""

    def __init__(self, expected_serial: str, file_serial: str):
        super().__init__(
            message=(
                f"El backup pertenece al equipo {file_serial}, pero el dispositivo seleccionado "
                f"está registrado con el serial {expected_serial}."
            ),
            status_code=status.HTTP_409_CONFLICT,
            error_code="BACKUP_DEVICE_MISMATCH",
            details={"expected_serial": expected_serial, "file_serial": file_serial},
        )


class RuleEvaluationError(HardeningException):
    """Lanzada cuando ocurre un fallo inesperado al evaluar una regla (HTTP 500)."""

    def __init__(self, rule_id: str, reason: str):
        super().__init__(
            message=f"Error durante la evaluación de la regla '{rule_id}': {reason}",
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            error_code="RULE_EVALUATION_FAILED",
            details={"rule_id": rule_id, "reason": reason},
        )


class ProfileConflictException(ConflictError):
    """Lanzada cuando el c?digo o nombre del perfil ya existe (HTTP 409)."""

    def __init__(self, field: str, value: str):
        super().__init__(
            message=f"Ya existe un perfil de hardening con {field} '{value}'.",
            details={"field": field, "value": value},
        )


class RuleIdConflictException(ConflictError):
    """Lanzada cuando un rule_id (código) ya existe dentro del mismo perfil (HTTP 409)."""

    def __init__(self, rule_ids: list[str]):
        super().__init__(
            message="Algunos rule_id ya existen en el perfil de hardening.",
            details={"rule_ids": rule_ids},
        )


class CannotDeleteSystemProfileException(HardeningException):
    """Lanzada al intentar eliminar físicamente un perfil de sistema (HTTP 400)."""

    def __init__(self, profile_id: str):
        super().__init__(
            message="Los perfiles de sistema no pueden eliminarse del catálogo.",
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="SYSTEM_PROFILE_DELETE_FORBIDDEN",
            details={"profile_id": profile_id},
        )


class SystemProfileProtectedException(ForbiddenError):
    """Lanzada al intentar modificar o eliminar un perfil de sistema (HTTP 403)."""

    def __init__(self, profile_id: str):
        super().__init__(
            message="Los perfiles de sistema no pueden modificarse ni eliminarse.",
            details={"profile_id": profile_id},
        )
