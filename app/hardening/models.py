# app/hardening/models.py

import enum
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.infrastructure.db.database import Base


class ProfileType(str, enum.Enum):
    SYSTEM = "SYSTEM"
    CUSTOM = "CUSTOM"


class ExecutionType(str, enum.Enum):
    FULL_STANDARD = "FULL_STANDARD"
    ASSIGNED_PROFILE = "ASSIGNED_PROFILE"
    CUSTOM_ADHOC = "CUSTOM_ADHOC"


class FindingStatus(str, enum.Enum):
    PASSED = "PASSED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class RuleSeverity(str, enum.Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RuleScope(str, enum.Enum):
    GLOBAL = "GLOBAL"
    PARTITION = "PARTITION"
    VDOM = "VDOM"


def _json_value(value: Any) -> Any:
    if isinstance(value, enum.Enum):
        return value.value
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def rule_rationale_from_data(data: Dict[str, Any]) -> Optional[str]:
    spec = data.get("rule_spec") or data.get("condition") or {}
    return data.get("rationale") or spec.get("rationale")


@dataclass
class CheckResult:
    field: str
    operator: str
    expected: Any
    observed: Any
    passed: bool
    reason: str = ""
    contributes_to_failure: bool = True

@dataclass
class ItemEvaluation:
    item_id: str
    item_label: str
    passed: bool
    checks: List[CheckResult] = field(default_factory=list)
    raw_excerpt: Dict[str, Any] = field(default_factory=dict)

@dataclass
class DeterministicRuleResult:
    rule_id: str
    title: str
    severity: str
    category: str
    scope: str
    entity: str
    status: str
    compliance_score: float
    total_items_in_scope: int
    evaluated_items_count: int
    passed_items_count: int
    failed_items_count: int
    condition_counts: Optional[tuple[int, int]] = None
    primary_failed_check: Optional[CheckResult] = None
    failed_item_ids: List[str] = field(default_factory=list)
    failed_items_details: List[ItemEvaluation] = field(default_factory=list)
    passed_items_details: List[ItemEvaluation] = field(default_factory=list)
    passed_items_sample: List[str] = field(default_factory=list)
    requirement: str = ""
    remediation_template: str = ""
    eval_ms: float = 0.0
    notes: str = ""
    not_applicable_cause: str = ""

class HardeningProfile(Base):
    __tablename__ = "hardening_profiles"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    name: Mapped[str] = mapped_column(String(150), nullable=False, unique=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    standard: Mapped[str] = mapped_column(String(50), default="CIS", nullable=False)
    code: Mapped[Optional[str]] = mapped_column(String(100), nullable=True, unique=True)
    version: Mapped[str] = mapped_column(String(30), default="1.0.0", nullable=False)
    target_platform: Mapped[str] = mapped_column(
        String(50), default="fortigate", nullable=False
    )
    category: Mapped[str] = mapped_column(String(50), default="custom", nullable=False)

    profile_type: Mapped[ProfileType] = mapped_column(
        Enum(ProfileType, values_callable=lambda x: [e.value for e in x]),
        default=ProfileType.CUSTOM,
        nullable=False,
    )
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default=text("true"), nullable=False
    )
    created_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    # Rules are owned by the profile; the database cascade removes unloaded rules.
    rules: Mapped[List["HardeningRule"]] = relationship(
        "HardeningRule",
        back_populates="profile",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="HardeningRule.code",
    )

    @property
    def is_system_profile(self) -> bool:
        return self.profile_type == ProfileType.SYSTEM

    def to_snapshot(self) -> Dict[str, Any]:
        """Desnormaliza los metadatos del perfil para preservar el historial de auditoría."""
        return {
            column: _json_value(getattr(self, column))
            for column in (
                "id",
                "name",
                "description",
                "standard",
                "code",
                "version",
                "target_platform",
                "category",
                "profile_type",
                "is_enabled",
                "created_by",
                "created_at",
                "updated_at",
            )
        }


class HardeningRule(Base):
    __tablename__ = "hardening_rules"
    __table_args__ = (
        UniqueConstraint("profile_id", "code", name="uq_hardening_rules_profile_code"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    profile_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "hardening_profiles.id",
            name="fk_hardening_rules_profile_id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    # Código funcional del benchmark (ej. "CIS-1.1"); único dentro de cada perfil.
    code: Mapped[str] = mapped_column(String(50), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    category: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    standard: Mapped[str] = mapped_column(String(50), nullable=False, index=True)

    target_platform: Mapped[str] = mapped_column(
        String(50), default="fortigate", nullable=False, index=True
    )
    default_severity: Mapped[RuleSeverity] = mapped_column(
        Enum(RuleSeverity, values_callable=lambda x: [e.value for e in x]),
        default=RuleSeverity.MEDIUM,
        nullable=False,
    )
    scope: Mapped[RuleScope] = mapped_column(
        Enum(RuleScope, values_callable=lambda x: [e.value for e in x]),
        default=RuleScope.VDOM,
        nullable=False,
        index=True,
    )
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default=text("true"), nullable=False
    )

    # Entidad semántica abstracta a auditar (ej. "system/dns", "network/wan_interface")
    target_entity: Mapped[str] = mapped_column(String(100), nullable=False, index=True)

    # {"min_version": "7.0.0", "max_version": null, "platforms": ["fortigate"], "required_capabilities": []}
    compatibility: Mapped[Dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    rule_spec: Mapped[Dict[str, Any]] = mapped_column(JSONB, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    profile: Mapped[HardeningProfile] = relationship(
        "HardeningProfile", back_populates="rules"
    )

    def to_snapshot(self) -> Dict[str, Any]:
        """Copia completa de la definición usada al auditar (compatible con el downgrade 0003)."""
        return {
            column: _json_value(getattr(self, column))
            for column in (
                "id",
                "profile_id",
                "code",
                "name",
                "description",
                "category",
                "standard",
                "target_platform",
                "default_severity",
                "scope",
                "is_enabled",
                "target_entity",
                "compatibility",
                "rule_spec",
                "created_at",
            )
        }


class AuditReport(Base):
    __tablename__ = "hardening_audit_reports"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    device_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("devices.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    partition_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("device_partitions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    execution_type: Mapped[ExecutionType] = mapped_column(
        Enum(ExecutionType, values_callable=lambda x: [e.value for e in x]),
        nullable=False,
    )
    # El historial sobrevive al borrado físico del perfil: la FK pasa a NULL.
    profile_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "hardening_profiles.id",
            name="fk_hardening_audit_reports_profile_id",
            ondelete="SET NULL",
        ),
        nullable=True,
        index=True,
    )
    profile_snapshot: Mapped[Optional[Dict[str, Any]]] = mapped_column(
        JSONB, nullable=True
    )

    # Versión de firmware real del firewall al momento de la auditoría
    firmware_version_evaluated: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)

    score: Mapped[float] = mapped_column(Float, nullable=False)
    total_passed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_partial: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_failed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_not_applicable: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    executed_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    findings: Mapped[List["AuditFinding"]] = relationship(
        "AuditFinding", back_populates="report", cascade="all, delete-orphan"
    )

    executor: Mapped[Optional[Any]] = relationship(
        "User", back_populates="executed_audits"
    )

    @property
    def profile_name(self) -> Optional[str]:
        return (self.profile_snapshot or {}).get("name")


class AuditFinding(Base):
    __tablename__ = "hardening_audit_findings"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    report_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("hardening_audit_reports.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # Referencia viva opcional; el snapshot conserva la regla tras su borrado físico.
    rule_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "hardening_rules.id",
            name="fk_hardening_audit_findings_rule_id",
            ondelete="SET NULL",
        ),
        nullable=True,
        index=True,
    )
    rule_snapshot: Mapped[Dict[str, Any]] = mapped_column(JSONB, nullable=False)
    scope: Mapped[RuleScope] = mapped_column(
        Enum(RuleScope, values_callable=lambda x: [e.value for e in x]),
        nullable=False,
    )
    # Partición evaluada (NULL = chasis global); identifica la VDOM dentro del reporte maestro.
    partition_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "device_partitions.id",
            name="fk_hardening_audit_findings_partition_id",
            ondelete="SET NULL",
        ),
        nullable=True,
        index=True,
    )
    # Snapshot del nombre: sobrevive al borrado de la partición.
    partition_name: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)

    status: Mapped[FindingStatus] = mapped_column(
        Enum(FindingStatus, values_callable=lambda x: [e.value for e in x]),
        nullable=False,
    )
    compliance_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    severity: Mapped[RuleSeverity] = mapped_column(
        Enum(RuleSeverity, values_callable=lambda x: [e.value for e in x]),
        nullable=False,
    )
    expected_value: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    remediation_cmd: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    details: Mapped[Optional[Dict[str, Any]]] = mapped_column(
        JSONB, nullable=True
    )
    defaulted_fields: Mapped[Dict[str, Any]] = mapped_column(
        JSONB,
        default=dict,
        server_default=text("'{}'::jsonb"),
        nullable=False,
    )

    report: Mapped[AuditReport] = relationship("AuditReport", back_populates="findings")
    rule: Mapped[Optional[HardeningRule]] = relationship("HardeningRule")

    @property
    def rule_code(self) -> Optional[str]:
        # Las filas migradas desde el catálogo antiguo guardan el código en "id".
        snapshot = self.rule_snapshot or {}
        return snapshot.get("code") or snapshot.get("id")

    @property
    def rule_name(self) -> Optional[str]:
        return (self.rule_snapshot or {}).get("name")

    @property
    def rule_description(self) -> Optional[str]:
        return (self.rule_snapshot or {}).get("description")

    @property
    def rule_rationale(self) -> Optional[str]:
        return rule_rationale_from_data(self.rule_snapshot or {})
