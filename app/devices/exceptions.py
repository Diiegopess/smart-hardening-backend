"""
Excepciones de Dominio exclusivas para Dispositivos Físicos.
"""

from typing import Optional

from fastapi import status
from app.core.exceptions import AppException


class DeviceNotFoundError(AppException):
    def __init__(self, message: str = "Dispositivo FortiGate no encontrado."):
        super().__init__(
            status_code=status.HTTP_404_NOT_FOUND,
            message=message,
            error_code="DEVICE_NOT_FOUND",
        )


class DeviceAlreadyExistsError(AppException):
    def __init__(
        self,
        message: str = "Ya existe un dispositivo registrado con esa dirección host o IP.",
    ):
        super().__init__(
            status_code=status.HTTP_409_CONFLICT,
            message=message,
            error_code="DEVICE_ALREADY_EXISTS",
        )


class DeviceOperationConflictError(AppException):
    """Raised when a live audit or another FortiGate operation owns the device lock."""

    def __init__(self, active_operation: Optional[str] = None):
        is_live_audit = active_operation == "live_audit"
        super().__init__(
            status_code=status.HTTP_409_CONFLICT,
            message=(
                "Ya existe una auditoría en vivo en curso para este dispositivo."
                if is_live_audit
                else "El dispositivo tiene otra operación en curso. Inténtalo nuevamente al finalizar."
            ),
            error_code="DEVICE_OPERATION_IN_PROGRESS",
            details={"active_operation": active_operation},
        )


class DeviceConnectionError(AppException):
    def __init__(
        self,
        message: str = "Error de conexión o comunicación con el dispositivo FortiGate.",
    ):
        super().__init__(
            status_code=status.HTTP_502_BAD_GATEWAY,
            message=message,
            error_code="DEVICE_CONNECTION_ERROR",
        )


class DeviceIdentityMismatchError(DeviceConnectionError):
    def __init__(
        self,
        message: str = "El número de serie detectado no coincide con el dispositivo registrado.",
    ):
        super().__init__(message=message)
        self.error_code = "DEVICE_IDENTITY_MISMATCH"


class InvalidDeviceConfigFileError(AppException):
    def __init__(
        self,
        message: str = "El archivo de configuración no es un backup válido de FortiOS.",
    ):
        super().__init__(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            message=message,
            error_code="INVALID_DEVICE_CONFIG_FILE",
        )


class OfflineDeviceOperationError(AppException):
    def __init__(
        self,
        message: str = "La operación requiere conectividad y no está disponible para dispositivos registrados desde archivo.",
    ):
        super().__init__(
            status_code=status.HTTP_409_CONFLICT,
            message=message,
            error_code="OFFLINE_DEVICE_OPERATION",
        )


class LiveDeviceConfigRefreshError(AppException):
    def __init__(
        self,
        message: str = (
            "El dispositivo se gestiona en vivo: usa Test/Sync en lugar de actualizar por archivo."
        ),
    ):
        super().__init__(
            status_code=status.HTTP_409_CONFLICT,
            message=message,
            error_code="LIVE_DEVICE_CONFIG_REFRESH",
        )


class ConfigDeviceMismatchError(AppException):
    def __init__(self, expected_serial: str, file_serial: str):
        super().__init__(
            status_code=status.HTTP_409_CONFLICT,
            message=(
                f"El backup pertenece al equipo {file_serial}, pero el dispositivo seleccionado "
                f"está registrado con el serial {expected_serial}."
            ),
            error_code="CONFIG_DEVICE_MISMATCH",
        )