"""Fachada principal de Hardening (orquestación delegada)."""

from typing import Any, Dict, List, Optional, Sequence, Tuple
from uuid import UUID

from app.hardening.engine.entity_catalog import EntityCatalog
from app.hardening.engine.evaluator import HardeningEvaluator
from app.hardening.engine.entity_records import FieldResolver
from app.hardening.engine.pipeline import AuditEvaluationPipeline
from app.hardening.exceptions import BackupDeviceMismatchException, InvalidExecutionPayloadException
from app.hardening.models import AuditReport, ExecutionType, HardeningProfile
from app.hardening.parsers.topology import TopologyInspector
from app.hardening.repository import HardeningRepository
from app.hardening.schemas import (
    AuditConnectionConfig,
    AuditReportResponse,
    SystemProfileSnapshotResponse,
    HardeningProfileDetailResponse,
    HardeningProfileImportRequest,
    HardeningRuleDetailResponse,
    HardeningRuleImportItem,
    HardeningProfileUpdateRequest,
    RuleGroupResponse,
)
from app.hardening.services.profile_admin_service import ProfileAdminService
from app.hardening.services.backup_audit_service import BackupAuditService
from app.hardening.services.live_audit_service import LiveAuditService
from app.hardening.services.report_query_service import ReportQueryService
from app.hardening.services.rule_resolver import HardeningRuleResolver
from app.infrastructure.integrations.base import BaseConfigFetcher
from app.infrastructure.integrations.fortinet.normalizers.network_normalizer import (
    FortinetNetworkNormalizer,
)
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider


class HardeningService:
    """Facade del dominio de Hardening para inyección en FastAPI."""

    def __init__(
        self,
        repository: HardeningRepository,
        fetcher: Optional[BaseConfigFetcher] = None,
        lock_client: Any = None,
    ):
        self.repository = repository
        self.fetcher = fetcher

        entity_catalog = EntityCatalog.load()
        pipeline = AuditEvaluationPipeline(
            evaluator=HardeningEvaluator(field_resolver=FieldResolver(catalog=entity_catalog))
        )
        network_normalizer = FortinetNetworkNormalizer()
        syntax_provider = (
            fetcher.provider if fetcher and hasattr(fetcher, "provider")
            else FortinetSyntaxProvider()
        )

        rule_resolver = HardeningRuleResolver(self.repository)

        self.query_service = ReportQueryService(self.repository)
        self.profile_admin = ProfileAdminService(self.repository)
        self.live_service = LiveAuditService(
            repository=self.repository,
            rule_resolver=rule_resolver,
            pipeline=pipeline,
            fetcher=self.fetcher,
            syntax_provider=syntax_provider,
            network_normalizer=network_normalizer,
            lock_client=lock_client,
        )
        self.backup_service = BackupAuditService(
            rule_resolver=rule_resolver,
            pipeline=pipeline,
            network_normalizer=network_normalizer,
            repository=self.repository,
            entity_catalog=entity_catalog,
        )

    # --- Consultas ---
    async def list_profiles(
        self, standard: Optional[str] = None, enabled_only: bool = False
    ) -> Sequence[HardeningProfile]:
        return await self.query_service.list_profiles(
            standard=standard, enabled_only=enabled_only
        )

    async def get_profile_by_id(self, profile_id: UUID) -> HardeningProfile:
        return await self.query_service.get_profile_by_id(profile_id)

    async def list_reports(
        self,
        device_id: Optional[UUID] = None,
        partition_id: Optional[UUID] = None,
        limit: int = 50,
        offset: int = 0,
        allowed_partition_ids: Optional[List[UUID]] = None,
    ) -> Sequence[Dict[str, Any]]:
        return await self.query_service.list_reports(
            device_id=device_id,
            partition_id=partition_id,
            limit=limit,
            offset=offset,
            allowed_partition_ids=allowed_partition_ids,
        )

    async def get_report_by_id(self, report_id: UUID) -> Optional[AuditReport]:
        return await self.query_service.get_report_by_id(report_id)

    async def get_latest_device_snapshot(
        self, device_id: UUID
    ) -> Optional[AuditReportResponse]:
        return await self.query_service.get_latest_device_snapshot(device_id)

    async def get_system_profile_snapshots(
        self, device_id: UUID
    ) -> List[SystemProfileSnapshotResponse]:
        return await self.query_service.get_system_profile_snapshots(device_id)

    async def get_available_rules_catalog(
        self, standard: Optional[str] = None
    ) -> List[RuleGroupResponse]:
        return await self.query_service.get_available_rules_catalog(standard=standard)

    # --- Administración de perfiles (JSON) ---
    async def import_profile_from_payload(
        self, payload: HardeningProfileImportRequest, created_by: UUID
    ) -> HardeningProfileDetailResponse:
        return await self.profile_admin.import_profile_from_payload(payload, created_by)

    async def get_profile_detail(self, profile_id: UUID) -> HardeningProfileDetailResponse:
        return await self.profile_admin.get_profile_detail(profile_id)

    async def export_profile(self, profile_id: UUID) -> HardeningProfileImportRequest:
        return await self.profile_admin.export_profile(profile_id)

    async def update_profile(
        self, profile_id: UUID, payload: HardeningProfileUpdateRequest
    ) -> HardeningProfileDetailResponse:
        return await self.profile_admin.update_profile(profile_id, payload)

    async def delete_profile(
        self, profile_id: UUID, *, allow_system_profile: bool = False
    ) -> None:
        await self.profile_admin.delete_profile(
            profile_id, allow_system_profile=allow_system_profile
        )

    async def get_rule_detail(self, rule_id: UUID) -> HardeningRuleDetailResponse:
        return await self.profile_admin.get_rule_detail(rule_id)

    async def export_rule(self, rule_id: UUID) -> HardeningRuleImportItem:
        return await self.profile_admin.export_rule(rule_id)

    async def import_rule(
        self, profile_id: UUID, item: HardeningRuleImportItem
    ) -> HardeningRuleDetailResponse:
        return await self.profile_admin.import_rule(profile_id, item)

    async def update_rule(
        self, rule_id: UUID, item: HardeningRuleImportItem
    ) -> HardeningRuleDetailResponse:
        return await self.profile_admin.update_rule(rule_id, item)

    async def delete_rule(self, rule_id: UUID) -> None:
        await self.profile_admin.delete_rule(rule_id)

    async def set_profile_enabled(
        self, profile_id: UUID, is_enabled: bool
    ) -> HardeningProfileDetailResponse:
        return await self.profile_admin.set_profile_enabled(profile_id, is_enabled)

    async def set_rule_enabled(
        self, rule_id: UUID, is_enabled: bool
    ) -> HardeningRuleDetailResponse:
        return await self.profile_admin.set_rule_enabled(rule_id, is_enabled)

    # --- Auditorías en Vivo ---
    async def execute_device_audit(
        self,
        device_id: UUID,
        execution_type: ExecutionType,
        connection_config: AuditConnectionConfig,
        profile_id: Optional[UUID] = None,
        adhoc_rule_ids: Optional[List[UUID]] = None,
        standard: Optional[str] = "CIS",
        executed_by: Optional[UUID] = None,
        raw_config: Optional[Any] = None,
    ) -> AuditReport:
        return await self.live_service.execute_device_audit(
            device_id=device_id,
            execution_type=execution_type,
            connection_config=connection_config,
            profile_id=profile_id,
            adhoc_rule_ids=adhoc_rule_ids,
            standard=standard,
            executed_by=executed_by,
            raw_config=raw_config,
        )

    async def execute_partition_audit(
        self,
        partition_id: UUID,
        execution_type: ExecutionType,
        connection_config: AuditConnectionConfig,
        parent_device_id: UUID,
        partition_name: str,
        profile_id: Optional[UUID] = None,
        adhoc_rule_ids: Optional[List[UUID]] = None,
        standard: Optional[str] = "CIS",
        executed_by: Optional[UUID] = None,
        raw_config: Optional[Any] = None,
    ) -> AuditReport:
        return await self.live_service.execute_partition_audit(
            partition_id=partition_id,
            execution_type=execution_type,
            connection_config=connection_config,
            parent_device_id=parent_device_id,
            partition_name=partition_name,
            profile_id=profile_id,
            adhoc_rule_ids=adhoc_rule_ids,
            standard=standard,
            executed_by=executed_by,
            raw_config=raw_config,
        )

    async def execute_full_device_audit(
        self,
        device_id: UUID,
        execution_type: ExecutionType,
        connection_config: AuditConnectionConfig,
        partition_targets: List[Tuple[UUID, str]],
        profile_id: Optional[UUID] = None,
        adhoc_rule_ids: Optional[List[UUID]] = None,
        standard: Optional[str] = "CIS",
        executed_by: Optional[UUID] = None,
        commit: bool = True,
        persist: bool = False,
    ) -> Dict[str, Any]:
        return await self.live_service.execute_full_device_audit(
            device_id=device_id,
            execution_type=execution_type,
            connection_config=connection_config,
            partition_targets=partition_targets,
            profile_id=profile_id,
            adhoc_rule_ids=adhoc_rule_ids,
            standard=standard,
            executed_by=executed_by,
            commit=commit,
            persist=persist,
        )

    # --- Auditorías Offline ---
    async def evaluate_backup_file(
        self,
        file_content: str,
        profile_id: Optional[UUID] = None,
        standard: Optional[str] = "CIS",
        adhoc_rule_ids: Optional[List[UUID]] = None,
        target_vdom: Optional[str] = None,
        is_global: bool = False,
    ) -> Dict[str, Any]:
        return await self.backup_service.evaluate(
            file_content=file_content,
            profile_id=profile_id,
            standard=standard,
            adhoc_rule_ids=adhoc_rule_ids,
            target_vdom=target_vdom,
            is_global=is_global,
        )

    @staticmethod
    def ensure_backup_belongs_to_device(
        file_content: str, expected_serial: Optional[str], filename: Optional[str] = None
    ) -> None:
        """
        Garantiza que el backup corresponda al equipo registrado comparando seriales.
        Si el archivo no declara serial no hay evidencia de discrepancia y se permite.
        """
        if not expected_serial:
            return
        file_serial = TopologyInspector.inspect_serial_number(file_content, filename)
        if file_serial and file_serial != expected_serial.strip().upper():
            raise BackupDeviceMismatchException(
                expected_serial=expected_serial.strip().upper(), file_serial=file_serial
            )

    async def execute_device_backup_audit(
        self,
        file_content: str,
        device_id: UUID,
        partition_targets: List[Tuple[UUID, str]],
        has_partitions_enabled: bool,
        profile_id: Optional[UUID] = None,
        standard: Optional[str] = "CIS",
        adhoc_rule_ids: Optional[List[UUID]] = None,
        executed_by: Optional[UUID] = None,
        expected_serial: Optional[str] = None,
        filename: Optional[str] = None,
    ) -> Dict[str, Any]:
        self.ensure_backup_belongs_to_device(file_content, expected_serial, filename)
        return await self.backup_service.audit_device_backup(
            file_content=file_content,
            device_id=device_id,
            partition_targets=partition_targets,
            has_partitions_enabled=has_partitions_enabled,
            profile_id=profile_id,
            standard=standard,
            adhoc_rule_ids=adhoc_rule_ids,
            executed_by=executed_by,
        )

    async def execute_system_profiles_backup_audit(
        self,
        file_content: str,
        device_id: UUID,
        partition_targets: List[Tuple[UUID, str]],
        has_partitions_enabled: bool,
        executed_by: Optional[UUID] = None,
    ) -> List[Dict[str, Any]]:
        """
        Audita el backup con cada perfil del sistema habilitado (un snapshot maestro por perfil).
        No confirma la transacción: el llamador decide commit/rollback de forma atómica.
        """
        results: List[Dict[str, Any]] = []
        for profile in await self.get_registration_profiles():
            report = await self.backup_service.audit_device_backup(
                file_content=file_content,
                device_id=device_id,
                partition_targets=partition_targets,
                has_partitions_enabled=has_partitions_enabled,
                profile_id=profile.id,
                standard=profile.standard,
                executed_by=executed_by,
                commit=False,
                persist=True,
            )
            results.append(
                {
                    "report_id": report["id"],
                    "profile_id": profile.id,
                    "profile_name": profile.name,
                    "score": report["overall_score"],
                }
            )
        return results

    async def get_registration_profiles(self) -> Sequence[HardeningProfile]:
        profiles = await self.repository.list_enabled_system_profiles()
        if not profiles:
            raise InvalidExecutionPayloadException(
                "No hay perfiles del sistema habilitados para generar los snapshots del dispositivo."
            )
        return profiles

    async def execute_system_profiles_live_audit(
        self,
        device_id: UUID,
        connection_config: AuditConnectionConfig,
        partition_targets: List[Tuple[UUID, str]],
        executed_by: Optional[UUID] = None,
    ) -> List[Dict[str, Any]]:
        """Guarda un reporte por perfil habilitado; el llamador controla la transaccion."""
        results: List[Dict[str, Any]] = []
        for profile in await self.get_registration_profiles():
            report = await self.execute_full_device_audit(
                device_id=device_id,
                execution_type=ExecutionType.FULL_STANDARD,
                connection_config=connection_config,
                partition_targets=partition_targets,
                profile_id=profile.id,
                standard=profile.standard,
                executed_by=executed_by,
                commit=False,
                persist=True,
            )
            results.append({
                "report_id": report["id"],
                "profile_id": profile.id,
                "profile_name": profile.name,
                "score": report["overall_score"],
            })
        return results

    async def execute_partition_backup_audit(
        self,
        file_content: str,
        device_id: UUID,
        partition_id: UUID,
        partition_name: str,
        profile_id: Optional[UUID] = None,
        standard: Optional[str] = "CIS",
        adhoc_rule_ids: Optional[List[UUID]] = None,
        executed_by: Optional[UUID] = None,
        expected_serial: Optional[str] = None,
        filename: Optional[str] = None,
    ) -> AuditReport:
        self.ensure_backup_belongs_to_device(file_content, expected_serial, filename)
        return await self.backup_service.audit_partition_backup(
            file_content=file_content,
            device_id=device_id,
            partition_id=partition_id,
            partition_name=partition_name,
            profile_id=profile_id,
            standard=standard,
            adhoc_rule_ids=adhoc_rule_ids,
            executed_by=executed_by,
        )