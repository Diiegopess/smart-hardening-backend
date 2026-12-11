"""Esquemas Pydantic y DTOs para el Dominio de Hardening."""

import enum
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

from app.devices.schemas import DeviceInterfaceCreate, DiscoveredDeviceInterface
from app.hardening.models import (
    ExecutionType,
    FindingStatus,
    ProfileType,
    RuleScope,
    RuleSeverity,
)


class AuditConnectionConfig(BaseModel):
    """DTO fuertemente tipado para credenciales y parámetros de transporte HTTP/FortiOS."""

    host: str
    port: int
    token: str
    fortios_version: Optional[str] = None
    serial_number: Optional[str] = None
    vdom: str
    is_global: bool = False
    has_vdom_enabled: bool = False
    has_disk: Optional[bool] = None
    max_vdoms: Optional[int] = None
    has_dedicated_mgmt: Optional[bool] = None
    hardware_model: Optional[str] = None
    api_capabilities: Optional[Dict[str, Any]] = None
    interfaces: List[DeviceInterfaceCreate] = Field(default_factory=list)


# --- Esquema de Reglas de un Perfil ---

class HardeningRuleResponse(BaseModel):
    """Representación de una regla propiedad de un perfil de cumplimiento."""
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    profile_id: uuid.UUID
    code: str
    name: str
    description: Optional[str] = None
    category: Optional[str] = None
    standard: Optional[str] = None
    default_severity: Optional[RuleSeverity] = None
    scope: Optional[RuleScope] = None
    target_entity: Optional[str] = None
    is_enabled: bool = True
    compatibility: Optional[Dict[str, Any]] = None
    rationale: Optional[str] = None


# --- Esquemas de Solicitudes y Respuestas ---

class DeviceAuditRequest(BaseModel):
    device_id: uuid.UUID
    execution_type: ExecutionType = ExecutionType.FULL_STANDARD
    profile_id: Optional[uuid.UUID] = None
    adhoc_rule_ids: Optional[List[uuid.UUID]] = None
    standard: Optional[str] = "CIS"
    raw_config: Optional[Any] = None


class PartitionAuditRequest(BaseModel):
    partition_id: uuid.UUID
    execution_type: ExecutionType = ExecutionType.FULL_STANDARD
    profile_id: Optional[uuid.UUID] = None
    adhoc_rule_ids: Optional[List[uuid.UUID]] = None
    standard: Optional[str] = "CIS"
    raw_config: Optional[Any] = None


class AuditExecutionRequest(BaseModel):
    device_id: Optional[uuid.UUID] = None
    partition_id: Optional[uuid.UUID] = None
    target_scope: Optional[str] = None
    execution_type: ExecutionType = ExecutionType.FULL_STANDARD
    profile_id: Optional[uuid.UUID] = None
    adhoc_rule_ids: Optional[List[uuid.UUID]] = None
    standard: Optional[str] = "CIS"
    connection_data: Optional[Dict[str, Any]] = None
    raw_config: Optional[Any] = None


class FindingEvidenceObservationResponse(BaseModel):
    """Observación técnica y su representación legible para el consumidor."""

    model_config = ConfigDict(extra="allow")

    field: Optional[str] = None
    observed: Optional[str] = None
    expected: Optional[str] = None
    matched: Optional[bool] = None


class FindingEvidenceGroupResponse(BaseModel):
    """Grupo de observaciones pertenecientes a un mismo elemento evaluado."""

    model_config = ConfigDict(extra="allow")

    subject: Optional[str] = None
    subject_label: Optional[str] = None
    matched: Optional[bool] = None
    observations: List[FindingEvidenceObservationResponse] = Field(
        default_factory=list
    )


class FindingDetailsResponse(BaseModel):
    """Detalles estructurados del hallazgo; admite metadatos técnicos adicionales."""

    model_config = ConfigDict(extra="allow")

    evidence: Optional[List[FindingEvidenceGroupResponse]] = None
    summary: Optional[str] = None
    finding_translation: Optional[str] = None
    evidence_summary: Optional[str] = None


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    # UUID de la regla viva; None si la regla o su perfil fueron eliminados.
    rule_id: Optional[uuid.UUID] = None
    rule_code: Optional[str] = None
    rule_name: Optional[str] = None
    rule_description: Optional[str] = None
    rule_rationale: Optional[str] = None
    scope: Optional[RuleScope] = None
    # Partición a la que pertenece el hallazgo dentro del reporte (None = chasis global).
    partition_id: Optional[uuid.UUID] = None
    partition_name: Optional[str] = None
    status: FindingStatus
    severity: RuleSeverity
    compliance_score: float
    reason: Optional[str] = None
    expected_value: Optional[str] = None
    remediation_cmd: Optional[str] = None
    defaulted_fields: Dict[str, Any] = Field(default_factory=dict)
    details: Optional[FindingDetailsResponse] = None

    @field_validator("defaulted_fields", mode="before")
    @classmethod
    def normalize_defaulted_fields(cls, value: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        return value or {}

    @field_serializer("details")
    def serialize_details(
        self, details: Optional[FindingDetailsResponse]
    ) -> Optional[Dict[str, Any]]:
        if details is None:
            return None
        return details.model_dump(exclude_unset=True)


class AuditReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    device_id: Optional[uuid.UUID] = None
    partition_id: Optional[uuid.UUID] = None
    partition_name: Optional[str] = None
    execution_type: ExecutionType
    profile_id: Optional[uuid.UUID] = None
    profile_name: Optional[str] = None
    firmware_version_evaluated: Optional[str] = None
    score: float
    total_passed: int
    total_partial: int
    total_failed: int
    total_not_applicable: int
    executed_at: datetime
    executed_by: Optional[uuid.UUID] = None
    findings: List[FindingResponse] = []


class SystemProfileSnapshotResponse(BaseModel):
    profile_id: uuid.UUID
    profile_name: str
    standard: str
    snapshot: Optional[AuditReportResponse] = None


class AuditReportListResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    device_id: Optional[uuid.UUID] = None
    partition_id: Optional[uuid.UUID] = None
    partition_name: Optional[str] = None
    execution_type: ExecutionType
    profile_id: Optional[uuid.UUID] = None
    profile_name: Optional[str] = None
    score: float
    total_passed: int
    total_partial: int
    total_failed: int
    total_not_applicable: int
    executed_at: datetime


class HardeningProfileResponse(BaseModel):
    """Perfil de hardening expuesto con su lista de reglas evaluadas."""
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    description: Optional[str] = None
    standard: str
    is_default: bool = False
    code: Optional[str] = None
    version: Optional[str] = None
    target_platform: Optional[str] = None
    category: Optional[str] = None
    profile_type: Optional[str] = None
    is_enabled: bool = True
    rules: List[HardeningRuleResponse] = []


class HardeningRuleCatalogItemResponse(BaseModel):
    """Contrato estable de una regla del catálogo consumido por el frontend."""

    model_config = ConfigDict(extra="allow")

    id: str
    code: str
    profile_id: Optional[str] = None
    profile_name: Optional[str] = None
    name: str
    description: Optional[str] = None
    category: Optional[str] = None
    standard: Optional[str] = None
    default_severity: Optional[RuleSeverity] = None
    scope: Optional[RuleScope] = None
    target_entity: Optional[str] = None
    compatibility: Dict[str, Any] = Field(default_factory=dict)
    is_enabled: bool = True
    rationale: Optional[str] = None


class RuleGroupResponse(BaseModel):
    category: str
    count: int
    rules: List[HardeningRuleCatalogItemResponse]


# --- Esquemas para Auditoría de Backup (Offline) ---

class BackupFileInspection(BaseModel):
    """Metadatos de un backup .conf expuestos a otros dominios sin ejecutar auditorías."""
    has_config_header: bool
    model: str
    firmware_version: Optional[str] = None
    build: Optional[str] = None
    hostname: Optional[str] = None
    serial_number: Optional[str] = None
    vdom_enabled: bool = False
    vdom_names: List[str] = []
    interfaces: List[DiscoveredDeviceInterface] = Field(default_factory=list)


class BackupDeviceInfoResponse(BaseModel):
    """Metadatos del dispositivo y ámbito de una evaluación offline."""

    model_config = ConfigDict(extra="allow")

    model: str
    firmware_version: Optional[str] = None
    build: Optional[str] = None
    vdom_enabled: bool = False
    vdom_evaluated: Optional[str] = None
    scope_evaluated: Optional[str] = None


class BackupScopeReportResponse(BaseModel):
    """Resumen tipado de hallazgos de un ámbito en una evaluación offline."""

    model_config = ConfigDict(extra="allow")

    score: float
    total_passed: int
    total_partial: int
    total_failed: int
    total_not_applicable: int
    findings: List[FindingResponse] = Field(default_factory=list)


class SystemProfileAuditResult(BaseModel):
    """Snapshot persistido al auditar un backup con un perfil del sistema."""
    report_id: uuid.UUID
    profile_id: uuid.UUID
    profile_name: str
    score: float

class BackupVDOMSummaryResponse(BaseModel):
    """Resumen de evaluación de un VDOM detectado en un archivo de configuración."""
    model_config = ConfigDict(from_attributes=True)

    vdom_name: str
    score: float
    total_passed: int
    total_partial: int
    total_failed: int
    total_not_applicable: int
    findings: List[FindingResponse] = Field(default_factory=list)


class BackupAuditResponse(BaseModel):
    device_info: BackupDeviceInfoResponse
    score: float
    overall_score: Optional[float] = None
    total_passed: int
    total_partial: int
    total_failed: int
    total_not_applicable: int
    total_rules_evaluated: int
    findings: List[FindingResponse] = Field(default_factory=list)
    global_report: Optional[BackupScopeReportResponse] = None
    vdom_reports: List[BackupVDOMSummaryResponse] = Field(default_factory=list)


# --- Esquemas para Auditoría Integral en Vivo (Full Device) ---

class FullDeviceAuditRequest(BaseModel):
    """Solicitud para auditoría integral en vivo: chasis y todas sus particiones."""
    device_id: uuid.UUID
    execution_type: ExecutionType = ExecutionType.FULL_STANDARD
    profile_id: Optional[uuid.UUID] = None
    adhoc_rule_ids: Optional[List[uuid.UUID]] = None
    standard: Optional[str] = "CIS"
    include_partition_ids: Optional[List[uuid.UUID]] = None


class PartitionAuditSummaryResponse(BaseModel):
    """Resumen de hallazgos por partición individual dentro de una auditoría completa."""
    model_config = ConfigDict(from_attributes=True)

    partition_id: uuid.UUID
    report_id: uuid.UUID
    partition_name: str
    score: float
    total_passed: int
    total_partial: int
    total_failed: int
    total_not_applicable: int
    findings: List[FindingResponse] = []


class FullDeviceAuditReportResponse(BaseModel):
    """Reporte integral consolidado del chasis y todas sus particiones."""
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    device_id: uuid.UUID
    execution_type: ExecutionType
    profile_id: Optional[uuid.UUID] = None
    firmware_version_evaluated: Optional[str] = None
    
    # Métricas consolidadas del hardware completo
    overall_score: float
    global_chassis_report: AuditReportResponse
    partition_reports: List[PartitionAuditSummaryResponse] = []
    
    executed_at: datetime
    executed_by: Optional[uuid.UUID] = None


class AuditReportExportSection(BaseModel):
    """Sección de hallazgos de un ámbito dentro de una exportación consolidada."""

    name: str
    score: float
    total_passed: int
    total_partial: int
    total_failed: int
    total_not_applicable: int
    findings: List[FindingResponse] = []


class AuditReportExportRequest(BaseModel):
    """Datos de un informe compuesto u offline que no tiene una fila única en BD."""

    id: str = Field(..., pattern=r"^[A-Za-z0-9_-]{1,100}$")
    device_id: Optional[uuid.UUID] = None
    device_name: Optional[str] = None
    execution_type: ExecutionType
    profile_id: Optional[uuid.UUID] = None
    firmware_version_evaluated: Optional[str] = None
    score: float
    total_passed: int
    total_partial: int
    total_failed: int
    total_not_applicable: int
    executed_at: datetime
    findings: List[FindingResponse] = []
    sections: List[AuditReportExportSection] = []


# --- Administraci?n de Perfiles y Reglas v?a JSON ---

class ProfileCategory(str, enum.Enum):
    COMPLIANCE = "compliance"
    THREAT_CAMPAIGN = "threat_campaign"
    CUSTOM = "custom"


PROFILE_CODE_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.\-]{1,49}$"


class HardeningRuleImportItem(BaseModel):
    """Regla declarativa individual de un perfil importable."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=50)
    title: str = Field(min_length=1, max_length=255)
    description: Optional[str] = None
    severity: RuleSeverity = RuleSeverity.MEDIUM
    scope: RuleScope = RuleScope.VDOM
    entity: str = Field(min_length=1, max_length=100)
    fields: List[str] = Field(default_factory=list)
    entities: List[str] = Field(default_factory=list)
    quantifier: str = "all"
    logic: str = "AND"
    checks: List[Dict[str, Any]] = Field(min_length=1)
    where: Dict[str, Any] = Field(default_factory=dict)
    precondition: Dict[str, Any] = Field(default_factory=dict)
    require_non_empty: bool = False
    aggregation: Optional[str] = None
    requirement: Optional[str] = None
    output_template: Dict[str, Any] = Field(default_factory=dict)
    remediation: Optional[str] = None
    rationale: Optional[str] = None
    category: Optional[str] = Field(default=None, max_length=100)
    compatibility: Optional[Dict[str, Any]] = None
    min_version: Optional[str] = None
    max_version: Optional[str] = None

    @field_validator("quantifier")
    @classmethod
    def _validate_quantifier(cls, value: str) -> str:
        from app.hardening.engine.resolver import validate_quantifier

        validate_quantifier(value)
        return value

    @field_validator("logic")
    @classmethod
    def _validate_logic(cls, value: str) -> str:
        from app.hardening.engine.resolver import validate_logic

        validate_logic(value)
        return value

    @field_validator("checks")
    @classmethod
    def _validate_checks(cls, value: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        from app.hardening.engine.resolver import validate_check_node

        for check in value:
            validate_check_node(check, "import")
        return value

    @model_validator(mode="after")
    def _validate_version_bounds(self) -> "HardeningRuleImportItem":
        from app.hardening.engine._helpers import check_version_bounds

        check_version_bounds(None, self.min_version, self.max_version)
        if self.compatibility:
            check_version_bounds(
                None, self.compatibility.get("min_version"), self.compatibility.get("max_version")
            )
        return self


def _ensure_unique_rule_ids(rules: Optional[List[HardeningRuleImportItem]]) -> None:
    if not rules:
        return
    seen: set[str] = set()
    duplicated = {r.id for r in rules if r.id in seen or seen.add(r.id)}
    if duplicated:
        raise ValueError(f"rule_id duplicados en el payload: {sorted(duplicated)}")


class HardeningProfileImportRequest(BaseModel):
    name: str = Field(min_length=1, max_length=150)
    code: str = Field(pattern=PROFILE_CODE_PATTERN)
    standard: Optional[str] = Field(default=None, min_length=1, max_length=50)
    description: Optional[str] = None
    version: str = Field(default="1.0.0", min_length=1, max_length=30)
    target_platform: str = Field(default="fortigate", min_length=1, max_length=50)
    category: ProfileCategory = ProfileCategory.CUSTOM
    rules: List[HardeningRuleImportItem] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_rules(self) -> "HardeningProfileImportRequest":
        _ensure_unique_rule_ids(self.rules)
        return self


class HardeningProfileUpdateRequest(BaseModel):
    """Actualizaci?n parcial de metadatos; si `rules` se env?a, reemplaza el conjunto de reglas."""

    name: Optional[str] = Field(default=None, min_length=1, max_length=150)
    description: Optional[str] = None
    version: Optional[str] = Field(default=None, min_length=1, max_length=30)
    target_platform: Optional[str] = Field(default=None, min_length=1, max_length=50)
    category: Optional[ProfileCategory] = None
    rules: Optional[List[HardeningRuleImportItem]] = None

    @model_validator(mode="after")
    def _validate_rules(self) -> "HardeningProfileUpdateRequest":
        _ensure_unique_rule_ids(self.rules)
        return self


class HardeningRuleDetailResponse(HardeningRuleImportItem):
    """Regla plana con su identificador de base de datos."""

    database_id: uuid.UUID
    profile_id: uuid.UUID
    is_enabled: bool = True


class HardeningEnabledUpdateRequest(BaseModel):
    is_enabled: bool


class HardeningProfileDetailResponse(BaseModel):
    id: uuid.UUID
    name: str
    code: Optional[str] = None
    description: Optional[str] = None
    version: str
    target_platform: str
    category: str
    standard: str
    profile_type: ProfileType
    is_enabled: bool = True
    created_at: datetime
    updated_at: datetime
    rules: List[HardeningRuleDetailResponse] = Field(default_factory=list)
