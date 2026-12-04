"""Capa de persistencia desacoplada para el módulo de Hardening."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence
from uuid import UUID, uuid4

from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.hardening.exceptions import ProfileNotFoundException
from app.hardening.models import (
    AuditFinding,
    AuditReport,
    ExecutionType,
    HardeningProfile,
    HardeningRule,
    ProfileType,
)


class HardeningRepository:
    """Repositorio puro para el dominio de Hardening sin acoplamiento a otros dominios."""

    def __init__(self, session: AsyncSession):
        self.session = session

    # =========================================================================
    # 1. REGLAS PARA EL MOTOR
    # =========================================================================

    async def get_rules_by_ids(self, rule_ids: Sequence[UUID]) -> Sequence[HardeningRule]:
        """Obtiene las reglas habilitadas filtradas por su UUID."""
        if not rule_ids:
            return []
        stmt = select(HardeningRule).where(
            HardeningRule.id.in_(list(rule_ids)),
            HardeningRule.is_enabled.is_(True),
        )
        result = await self.session.execute(stmt)
        return result.scalars().all()

    async def get_all_active_rules(
        self, standard: Optional[str] = None
    ) -> Sequence[HardeningRule]:
        """Reglas habilitadas del estándar, sin repetir códigos (prioriza perfiles SYSTEM)."""
        stmt = (
            select(HardeningRule)
            .join(HardeningProfile, HardeningRule.profile_id == HardeningProfile.id)
            .where(
                HardeningRule.is_enabled.is_(True),
                HardeningProfile.is_enabled.is_(True),
            )
        )
        if standard:
            stmt = stmt.where(HardeningRule.standard == standard)
        stmt = stmt.order_by(
            (HardeningProfile.profile_type != ProfileType.SYSTEM),
            HardeningProfile.created_at,
            HardeningRule.code,
        )

        unique_rules: Dict[str, HardeningRule] = {}
        for rule in (await self.session.execute(stmt)).scalars():
            unique_rules.setdefault(rule.code, rule)
        return list(unique_rules.values())

    async def get_catalog_rules(
        self, standard: Optional[str] = None
    ) -> Sequence[HardeningRule]:
        """Lista todas las reglas habilitadas de todos los perfiles para selección ad-hoc."""
        stmt = (
            select(HardeningRule)
            .options(selectinload(HardeningRule.profile))
            .where(HardeningRule.is_enabled.is_(True))
        )
        if standard:
            stmt = stmt.where(HardeningRule.standard == standard)
        stmt = stmt.order_by(HardeningRule.category, HardeningRule.code, HardeningRule.id)
        return (await self.session.execute(stmt)).scalars().all()

    # =========================================================================
    # 2. PERFILES
    # =========================================================================

    async def get_all_profiles(
        self, standard: Optional[str] = None, enabled_only: bool = False
    ) -> Sequence[HardeningProfile]:
        """Obtiene los perfiles de hardening cargando sus reglas."""
        stmt = select(HardeningProfile).options(selectinload(HardeningProfile.rules))
        if enabled_only:
            stmt = stmt.where(HardeningProfile.is_enabled.is_(True))
        if standard:
            stmt = stmt.where(HardeningProfile.standard == standard)

        stmt = stmt.order_by(HardeningProfile.created_at.desc())
        result = await self.session.execute(stmt)
        return result.unique().scalars().all()

    async def get_profile_by_id(self, profile_id: UUID) -> HardeningProfile:
        """Obtiene un perfil cargando impacientemente sus reglas."""
        stmt = (
            select(HardeningProfile)
            .options(selectinload(HardeningProfile.rules))
            .where(HardeningProfile.id == profile_id)
        )
        profile = (await self.session.execute(stmt)).scalar_one_or_none()
        if not profile:
            raise ProfileNotFoundException(str(profile_id))
        return profile

    async def get_profile_rule_ids(self, profile_id: UUID) -> List[UUID]:
        """Retorna los UUID de las reglas habilitadas de un perfil."""
        profile = await self.get_profile_by_id(profile_id)
        return [rule.id for rule in profile.rules if rule.is_enabled]

    async def get_profile_with_rules(self, profile_id: UUID) -> HardeningProfile:
        """Recupera un perfil con sus reglas recargadas desde la base de datos."""
        stmt = (
            select(HardeningProfile)
            .options(selectinload(HardeningProfile.rules))
            .where(HardeningProfile.id == profile_id)
            .execution_options(populate_existing=True)
        )
        profile = (await self.session.execute(stmt)).scalar_one_or_none()
        if not profile:
            raise ProfileNotFoundException(str(profile_id))
        return profile

    async def find_profile_by_code(
        self, code: str, *, with_rules: bool = False
    ) -> Optional[HardeningProfile]:
        stmt = select(HardeningProfile).where(HardeningProfile.code == code)
        if with_rules:
            stmt = stmt.options(selectinload(HardeningProfile.rules))
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def find_profile_by_name(self, name: str) -> Optional[HardeningProfile]:
        stmt = select(HardeningProfile).where(HardeningProfile.name == name)
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def list_enabled_system_profiles(self) -> Sequence[HardeningProfile]:
        """Perfiles del sistema habilitados (con sus reglas), ordenados por nombre."""
        stmt = (
            select(HardeningProfile)
            .options(selectinload(HardeningProfile.rules))
            .where(
                HardeningProfile.profile_type == ProfileType.SYSTEM,
                HardeningProfile.is_enabled.is_(True),
            )
            .order_by(HardeningProfile.name)
        )
        return (await self.session.execute(stmt)).scalars().all()

    async def find_system_profile_by_name(self, name: str) -> Optional[HardeningProfile]:
        stmt = (
            select(HardeningProfile)
            .options(selectinload(HardeningProfile.rules))
            .where(
                HardeningProfile.name == name,
                HardeningProfile.profile_type == ProfileType.SYSTEM,
            )
        )
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def add_profile(self, profile: HardeningProfile) -> HardeningProfile:
        self.session.add(profile)
        await self.session.flush()
        return profile

    async def delete_profile(self, profile: HardeningProfile) -> None:
        """Borrado físico: PostgreSQL elimina las reglas (CASCADE) y desvincula auditorías (SET NULL)."""
        await self.session.delete(profile)
        await self.session.flush()

    # =========================================================================
    # 3. REGLAS INDIVIDUALES
    # =========================================================================

    async def get_rule(self, rule_id: UUID) -> Optional[HardeningRule]:
        """Recupera una regla (habilitada o no) por su UUID."""
        stmt = (
            select(HardeningRule)
            .where(HardeningRule.id == rule_id)
            .execution_options(populate_existing=True)
        )
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def find_rule_by_code(
        self, profile_id: UUID, code: str
    ) -> Optional[HardeningRule]:
        stmt = select(HardeningRule).where(
            HardeningRule.profile_id == profile_id, HardeningRule.code == code
        )
        return (await self.session.execute(stmt)).scalar_one_or_none()

    async def add_rule(self, rule: HardeningRule) -> HardeningRule:
        self.session.add(rule)
        await self.session.flush()
        return rule

    async def delete_rule(self, rule: HardeningRule) -> None:
        """Borrado físico; los hallazgos históricos conservan su rule_snapshot."""
        await self.session.delete(rule)
        await self.session.flush()

    # =========================================================================
    # 4. TRANSACCIÓN
    # =========================================================================

    async def flush(self) -> None:
        await self.session.flush()

    async def commit(self) -> None:
        await self.session.commit()

    async def rollback(self) -> None:
        await self.session.rollback()

    # =========================================================================
    # 5. PERSISTENCIA DE REPORTES Y HALLAZGOS
    # =========================================================================

    async def _resolve_rules(
        self, rule_ids: Sequence[UUID], known_rules: Sequence[HardeningRule]
    ) -> Dict[UUID, HardeningRule]:
        rules = {rule.id: rule for rule in known_rules}
        missing = [rule_id for rule_id in rule_ids if rule_id not in rules]
        if missing:
            stmt = select(HardeningRule).where(HardeningRule.id.in_(missing))
            rules.update({rule.id: rule for rule in (await self.session.execute(stmt)).scalars()})
        return rules

    async def save_audit_report(
        self,
        execution_type: ExecutionType,
        score: float,
        total_passed: int,
        total_failed: int,
        total_not_applicable: int,
        findings_data: List[dict],
        total_partial: int = 0,
        firmware_version_evaluated: Optional[str] = None,
        device_id: Optional[UUID] = None,
        partition_id: Optional[UUID] = None,
        profile_id: Optional[UUID] = None,
        executed_by: Optional[UUID] = None,
        rules: Sequence[HardeningRule] = (),
        commit: bool = True,
    ) -> AuditReport:
        """Crea la cabecera del reporte y sus hallazgos con snapshots desnormalizados.

        Con ``commit=False`` solo hace flush para que el llamador controle la transacción.
        """
        report = await self.build_audit_report(
            execution_type=execution_type,
            score=score,
            total_passed=total_passed,
            total_failed=total_failed,
            total_not_applicable=total_not_applicable,
            findings_data=findings_data,
            total_partial=total_partial,
            firmware_version_evaluated=firmware_version_evaluated,
            device_id=device_id,
            partition_id=partition_id,
            profile_id=profile_id,
            executed_by=executed_by,
            rules=rules,
            volatile=False,
        )
        self.session.add(report)

        if commit:
            await self.session.commit()
        else:
            await self.session.flush()

        report_or_none = await self.get_report_by_id(report.id)
        assert report_or_none is not None
        return report_or_none

    async def build_audit_report(
        self,
        execution_type: ExecutionType,
        score: float,
        total_passed: int,
        total_failed: int,
        total_not_applicable: int,
        findings_data: List[dict],
        total_partial: int = 0,
        firmware_version_evaluated: Optional[str] = None,
        device_id: Optional[UUID] = None,
        partition_id: Optional[UUID] = None,
        profile_id: Optional[UUID] = None,
        executed_by: Optional[UUID] = None,
        rules: Sequence[HardeningRule] = (),
        volatile: bool = True,
    ) -> AuditReport:
        """Construye el reporte y sus hallazgos en memoria; nunca lo agrega a la sesión.

        Con ``volatile=True`` asigna id y fecha locales para que el resultado sea serializable
        sin tocar la BD (auditorías del módulo Hardening que no generan historial).
        """
        profile = (
            await self.session.get(HardeningProfile, profile_id) if profile_id else None
        )
        rules_by_id = await self._resolve_rules(
            [f_data["rule_id"] for f_data in findings_data], rules
        )

        report = AuditReport(
            id=uuid4(),
            device_id=device_id,
            partition_id=partition_id,
            execution_type=execution_type,
            profile_id=profile_id,
            profile_snapshot=profile.to_snapshot() if profile else None,
            firmware_version_evaluated=firmware_version_evaluated,
            score=score,
            total_passed=total_passed,
            total_partial=total_partial,
            total_failed=total_failed,
            total_not_applicable=total_not_applicable,
            executed_by=executed_by,
        )
        if volatile:
            report.executed_at = datetime.now(timezone.utc)

        findings: List[AuditFinding] = []
        for f_data in findings_data:
            rule = rules_by_id.get(f_data["rule_id"])
            if rule is None:
                raise ValueError(
                    f"No se puede auditar la regla inexistente '{f_data['rule_id']}'."
                )
            findings.append(
                AuditFinding(
                    id=uuid4(),
                    report_id=report.id,
                    rule_id=rule.id,
                    rule_snapshot=rule.to_snapshot(),
                    scope=rule.scope,
                    status=f_data["status"],
                    compliance_score=f_data.get("compliance_score", 0.0),
                    severity=f_data["severity"],
                    current_value=f_data.get("current_value"),
                    expected_value=f_data.get("expected_value"),
                    remediation_cmd=f_data.get("remediation_cmd"),
                    details=f_data.get("details"),
                    defaulted_fields=f_data.get("defaulted_fields") or {},
                    partition_id=f_data.get("partition_id", partition_id),
                    partition_name=f_data.get("partition_name"),
                )
            )
        report.findings = findings
        return report

    async def get_report_by_id(self, report_id: UUID) -> Optional[AuditReport]:
        """Obtiene un reporte de auditoría completo con sus hallazgos."""
        stmt = (
            select(AuditReport)
            .options(selectinload(AuditReport.findings))
            .where(AuditReport.id == report_id)
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_latest_audit_report(self, device_id: UUID) -> Optional[AuditReport]:
        """Obtiene el snapshot más reciente del dispositivo (chasis global, sin particiones)."""
        stmt = (
            select(AuditReport)
            .options(selectinload(AuditReport.findings))
            .where(
                AuditReport.device_id == device_id,
                # Los reportes de partición también guardan el device_id del equipo padre.
                AuditReport.partition_id.is_(None),
            )
            .order_by(AuditReport.executed_at.desc(), AuditReport.id.desc())
            .limit(1)
        )
        result = await self.session.execute(stmt)
        return result.scalars().first()

    async def get_latest_profile_reports(
        self, device_id: UUID, profile_ids: Sequence[UUID]
    ) -> Sequence[AuditReport]:
        stmt = (
            select(AuditReport)
            .options(selectinload(AuditReport.findings))
            .where(
                AuditReport.device_id == device_id,
                AuditReport.partition_id.is_(None),
                AuditReport.profile_id.in_(profile_ids),
            )
            .distinct(AuditReport.profile_id)
            .order_by(
                AuditReport.profile_id, AuditReport.executed_at.desc(), AuditReport.id.desc()
            )
        )
        return (await self.session.execute(stmt)).scalars().all()

    @staticmethod
    def _findings_in_partitions(*conditions: Any) -> Any:
        return (
            select(AuditFinding.id)
            .where(AuditFinding.report_id == AuditReport.id, *conditions)
            .exists()
        )

    async def get_reports(
        self,
        device_id: Optional[UUID] = None,
        partition_id: Optional[UUID] = None,
        limit: int = 50,
        offset: int = 0,
        allowed_partition_ids: Optional[List[UUID]] = None,
    ) -> Sequence[Dict[str, Any]]:
        stmt = (
            select(
                AuditReport.id,
                AuditReport.device_id,
                AuditReport.partition_id,
                AuditReport.execution_type,
                AuditReport.profile_id,
                func.coalesce(
                    HardeningProfile.name,
                    AuditReport.profile_snapshot["name"].astext,
                ).label("profile_name"),
                AuditReport.firmware_version_evaluated,
                AuditReport.score,
                AuditReport.total_passed,
                AuditReport.total_partial,
                AuditReport.total_failed,
                AuditReport.total_not_applicable,
                (
                    AuditReport.total_passed
                    + AuditReport.total_partial
                    + AuditReport.total_failed
                    + AuditReport.total_not_applicable
                ).label("total_rules_evaluated"),
                AuditReport.executed_at,
            )
            .select_from(AuditReport)
            .outerjoin(
                HardeningProfile, AuditReport.profile_id == HardeningProfile.id
            )
        )

        if device_id:
            stmt = stmt.where(AuditReport.device_id == device_id)
        if partition_id:
            # Incluye reportes maestros (auditoría integral) con hallazgos de la partición.
            stmt = stmt.where(
                or_(
                    AuditReport.partition_id == partition_id,
                    self._findings_in_partitions(AuditFinding.partition_id == partition_id),
                )
            )
        if allowed_partition_ids is not None:
            # Un reporte maestro solo es visible si todas sus particiones están autorizadas.
            stmt = stmt.where(
                or_(
                    AuditReport.partition_id.in_(allowed_partition_ids),
                    and_(
                        AuditReport.partition_id.is_(None),
                        self._findings_in_partitions(
                            AuditFinding.partition_id.in_(allowed_partition_ids)
                        ),
                        ~self._findings_in_partitions(
                            AuditFinding.partition_id.is_not(None),
                            AuditFinding.partition_id.not_in(allowed_partition_ids),
                        ),
                    ),
                )
            )

        stmt = stmt.order_by(AuditReport.executed_at.desc()).limit(limit).offset(offset)

        result = await self.session.execute(stmt)
        return [dict(row) for row in result.mappings().all()]
