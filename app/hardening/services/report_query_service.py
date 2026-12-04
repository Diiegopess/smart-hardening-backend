"""Consultas de solo lectura para perfiles, catálogos y reportes de auditoría."""

from typing import Any, Dict, List, Optional, Sequence
from uuid import UUID

from app.hardening.models import AuditReport, HardeningProfile
from app.hardening.repository import HardeningRepository
from app.hardening.schemas import (
    AuditReportResponse,
    HardeningRuleCatalogItemResponse,
    RuleGroupResponse,
    SystemProfileSnapshotResponse,
)


class ReportQueryService:
    """Gestiona lecturas y transformaciones DTO de perfiles, reportes y catálogo."""

    def __init__(self, repository: HardeningRepository):
        self.repository = repository

    async def list_profiles(
        self, standard: Optional[str] = None, enabled_only: bool = False
    ) -> Sequence[HardeningProfile]:
        return await self.repository.get_all_profiles(
            standard=standard, enabled_only=enabled_only
        )

    async def get_profile_by_id(self, profile_id: UUID) -> HardeningProfile:
        return await self.repository.get_profile_by_id(profile_id)

    async def list_reports(
        self,
        device_id: Optional[UUID] = None,
        partition_id: Optional[UUID] = None,
        limit: int = 50,
        offset: int = 0,
        allowed_partition_ids: Optional[List[UUID]] = None,
    ) -> Sequence[Dict[str, Any]]:
        return await self.repository.get_reports(
            device_id=device_id,
            partition_id=partition_id,
            limit=limit,
            offset=offset,
            allowed_partition_ids=allowed_partition_ids,
        )

    async def get_report_by_id(self, report_id: UUID) -> Optional[AuditReport]:
        return await self.repository.get_report_by_id(report_id)

    async def get_latest_device_snapshot(
        self, device_id: UUID
    ) -> Optional[AuditReportResponse]:
        """Retorna el último snapshot persistido; nunca dispara auditorías nuevas."""
        report = await self.repository.get_latest_audit_report(device_id)
        if report is None:
            return None
        return AuditReportResponse.model_validate(report)

    async def get_available_rules_catalog(
        self, standard: Optional[str] = None
    ) -> List[RuleGroupResponse]:
        rules = await self.repository.get_catalog_rules(standard=standard)
        grouped: Dict[str, List[HardeningRuleCatalogItemResponse]] = {}

        for rule in rules:
            cat = rule.category.upper() if rule.category else "GENERAL"
            scope_val = getattr(rule.scope, "value", rule.scope)
            rule_spec = rule.rule_spec or {}
            item = HardeningRuleCatalogItemResponse(
                id=str(rule.id),
                code=rule.code,
                profile_id=str(rule.profile_id),
                profile_name=rule.profile.name if rule.profile else None,
                name=rule.name,
                description=rule.description,
                category=cat,
                standard=rule.standard,
                default_severity=getattr(
                    rule.default_severity, "value", rule.default_severity
                ),
                scope=scope_val,
                target_entity=getattr(rule, "target_entity", "") or "",
                compatibility=getattr(rule, "compatibility", None) or {},
                is_enabled=rule.is_enabled,
                compliance_criterion=rule_spec.get("compliance_criterion"),
                finding_explanation=rule_spec.get("finding_explanation"),
                rationale=rule_spec.get("rationale"),
            )
            grouped.setdefault(cat, []).append(item)

        return [
            RuleGroupResponse(category=cat_name, count=len(items), rules=items)
            for cat_name, items in grouped.items()
        ]

    async def get_system_profile_snapshots(
        self, device_id: UUID
    ) -> List[SystemProfileSnapshotResponse]:
        profiles = await self.repository.list_enabled_system_profiles()
        if not profiles:
            return []
        reports = await self.repository.get_latest_profile_reports(
            device_id, [profile.id for profile in profiles]
        )
        by_profile = {report.profile_id: report for report in reports}
        return [
            SystemProfileSnapshotResponse(
                profile_id=profile.id,
                profile_name=profile.name,
                standard=profile.standard,
                snapshot=AuditReportResponse.model_validate(by_profile[profile.id])
                if profile.id in by_profile else None,
            )
            for profile in profiles
        ]