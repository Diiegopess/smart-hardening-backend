"""
Esquemas Pydantic para dispositivos, capacidades e interfaces Fortinet.
"""

import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Optional
from pydantic import AliasChoices, BaseModel, ConfigDict, Field

from app.devices.models import (
    DeviceRegistrationSource,
    InterfaceRole,
    InterfaceType,
    PartitionKind,
    PlatformType,
)


class FortiOSVersion(str, Enum):
    V6_4 = "6.4"
    V7_0 = "7.0"
    V7_2 = "7.2"
    V7_4 = "7.4"


class DeviceBase(BaseModel):
    name: str = Field(..., min_length=2, max_length=150, description="Identificador amigable del equipo")
    host: str = Field(..., description="Dirección IP o FQDN de gestión HTTPS")
    port: int = Field(default=443, ge=1, le=65535, description="Puerto de gestión de la API")
    fortios_version: str = Field(default="7.2", description="Versión principal de FortiOS (7.0, 7.2, 7.4)")
    is_active: bool = Field(default=True, description="Habilita/Deshabilita consultas al equipo")
    platform_type: PlatformType = PlatformType.HARDWARE
    hardware_model: Optional[str] = None
    has_disk: Optional[bool] = None
    max_vdoms: Optional[int] = None
    api_capabilities: Optional[dict[str, Any]] = None


class DeviceCreate(DeviceBase):
    api_token: str = Field(..., min_length=10, description="Token REST API generado en FortiOS")
    has_vdom_enabled: bool = Field(default=False, description="True si tiene múltiples VDOMs activos")
    partition_kind: Optional[PartitionKind] = None
    partition_name: Optional[str] = Field(
        None,
        min_length=1,
        max_length=100,
        description="Nombre de la partición inicial",
    )
    client_id: Optional[uuid.UUID] = Field(
        None, description="ID del cliente asignado a la partición principal"
    )


class DevicePartitionBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    kind: PartitionKind = PartitionKind.VDOM
    is_root: bool = False
    is_active: bool = True


class DevicePartitionCreate(DevicePartitionBase):
    device_id: uuid.UUID
    client_id: Optional[uuid.UUID] = None


class DevicePartitionRead(DevicePartitionBase):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    device_id: uuid.UUID
    client_id: Optional[uuid.UUID] = None
    created_at: datetime
    updated_at: datetime


class DevicePartitionSyncResult(BaseModel):
    device_id: uuid.UUID
    kind: PartitionKind
    total_found: int
    created: int
    unchanged: int


class DeviceInterfaceBase(BaseModel):
    name: str
    type: InterfaceType
    role: InterfaceRole = InterfaceRole.UNDEFINED
    is_management: bool = False


class DeviceInterfaceCreate(DeviceInterfaceBase):
    partition_id: Optional[uuid.UUID] = None


class DiscoveredDeviceInterface(DeviceInterfaceBase):
    """Interfaz sondeada antes de asignar IDs persistidos."""
    vdom: Optional[str] = None


class DeviceInterfaceResponse(DeviceInterfaceBase):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    device_id: uuid.UUID
    partition_id: Optional[uuid.UUID] = None
    last_synced_at: datetime
    created_at: datetime


class DeviceUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=150)
    host: Optional[str] = None
    port: Optional[int] = Field(None, ge=1, le=65535)
    api_token: Optional[str] = Field(None, min_length=10)
    fortios_version: Optional[str] = None
    has_vdom_enabled: Optional[bool] = None
    is_active: Optional[bool] = None
    client_id: Optional[uuid.UUID] = Field(
        default=None,
        description="Cliente asignado a la VDOM root; null permite desvincularlo",
    )


class DeviceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    host: Optional[str] = None
    port: Optional[int] = None
    registration_source: DeviceRegistrationSource = DeviceRegistrationSource.API
    platform_type: PlatformType = PlatformType.HARDWARE
    hardware_model: Optional[str] = None
    has_disk: Optional[bool] = None
    max_vdoms: Optional[int] = None
    api_capabilities: Optional[dict[str, Any]] = None
    fortios_version: str = Field(validation_alias=AliasChoices("os_version", "fortios_version"))
    serial_number: Optional[str] = None
    has_vdom_enabled: bool = Field(
        validation_alias=AliasChoices("has_partitions_enabled", "has_vdom_enabled")
    )
    is_active: bool
    active_operation: Optional[str] = None
    is_live_audit_running: bool = False
    created_at: datetime
    updated_at: datetime

    partitions: list[DevicePartitionRead] = Field(default_factory=list)
    interfaces: list[DeviceInterfaceResponse] = Field(default_factory=list)


DeviceRead = DeviceResponse


class ConfigFileMetadata(BaseModel):
    """Metadatos extraídos de un backup .conf de FortiOS (provistos por el puerto de inspección)."""
    model: str = "FortiGate"
    firmware_version: Optional[str] = None
    build: Optional[str] = None
    hostname: Optional[str] = None
    serial_number: Optional[str] = None
    vdom_enabled: bool = False
    partition_names: list[str] = Field(default_factory=list)
    interfaces: list[DiscoveredDeviceInterface] = Field(default_factory=list)


class InitialConfigAudit(BaseModel):
    """Snapshot de hardening generado automáticamente al registrar el .conf."""
    report_id: uuid.UUID
    profile_id: uuid.UUID
    profile_name: str
    score: float


class DeviceConfigRegistrationResponse(DeviceResponse):
    """Dispositivo offline creado a partir de un archivo .conf junto con lo detectado en él."""
    detected_model: str
    detected_build: Optional[str] = None
    detected_partitions: list[str] = Field(default_factory=list)
    initial_audits: list[InitialConfigAudit] = Field(default_factory=list)


class ConfigFileInspectionResponse(BaseModel):
    """Vista previa de un backup .conf antes de registrar/actualizar (no persiste nada)."""
    model: str
    firmware_version: str
    build: Optional[str] = None
    hostname: Optional[str] = None
    serial_number: Optional[str] = None
    serial_detected: bool = False
    vdom_enabled: bool = False
    partition_names: list[str] = Field(default_factory=list)
    already_registered: bool = False


class DeviceConfigRefreshResponse(DeviceConfigRegistrationResponse):
    """Resultado de actualizar un dispositivo offline con un nuevo backup (nuevo snapshot)."""
    previous_fortios_version: str
    added_partitions: list[str] = Field(default_factory=list)
    deactivated_partitions: list[str] = Field(default_factory=list)


class DeviceBackupAuditTarget(BaseModel):
    """DTO interno para que Hardening audite backups .conf sin acoplarse al ORM de devices."""
    device_id: uuid.UUID
    has_partitions_enabled: bool
    registration_source: DeviceRegistrationSource
    serial_number: Optional[str] = None
    partitions: list[tuple[uuid.UUID, str]] = Field(default_factory=list)


class DeviceConnectionData(BaseModel):
    """DTO interno para consumo seguro por otros servicios (p. ej. vdoms, hardening)."""
    device_id: uuid.UUID
    host: str
    port: int
    decrypted_token: str
    fortios_version: Optional[str] = Field(default=None, description="Versión de FortiOS registrada en el dispositivo")
    serial_number: Optional[str] = None
    has_vdom_enabled: bool = False
    has_disk: Optional[bool] = None
    max_vdoms: Optional[int] = None
    has_dedicated_mgmt: Optional[bool] = None
    hardware_model: Optional[str] = None
    api_capabilities: Optional[dict[str, Any]] = None
    interfaces: list[DeviceInterfaceCreate] = Field(default_factory=list)


class ConnectivityCheckResult(BaseModel):
    """Resultado de la prueba de conexión contra el FortiGate."""
    is_reachable: bool
    status_code: Optional[int] = None
    detected_device_type: Optional[str] = None
    serial_number: Optional[str] = None
    detected_version: Optional[str] = None
    hardware_model: Optional[str] = None
    platform_type: Optional[PlatformType] = None
    os_version: Optional[str] = None
    has_disk: Optional[bool] = None
    max_vdoms: Optional[int] = None
    api_capabilities: Optional[dict[str, Any]] = None
    vdom_mode: Optional[str] = None
    latency_ms: Optional[float] = None
    error_message: Optional[str] = None
    vdoms: list[str] = Field(default_factory=list)
    interfaces: list[DiscoveredDeviceInterface] = Field(default_factory=list)


class DeviceTestConnectionRequest(BaseModel):
    """Payload para test de conectividad previo al registro."""
    host: str = Field(..., description="IP o FQDN del FortiGate")
    port: int = Field(default=443, ge=1, le=65535)
    api_token: str = Field(..., min_length=10, description="Token REST API")