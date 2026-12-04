# app/hardening/services/backup_audit_service.py
"""Servicio especializado en la evaluación offline de archivos .conf de FortiOS."""

import logging
from typing import Any, Dict, List, Optional, Tuple
from uuid import UUID

from app.hardening.engine.pipeline import AuditEvaluationPipeline
from app.hardening.exceptions import InvalidExecutionPayloadException
from app.hardening.models import AuditReport, ExecutionType
from app.hardening.parsers.fortios_conf_parser import FortiOSConfParser
from app.hardening.parsers.topology import BackupMetadata
from app.hardening.repository import HardeningRepository
from app.hardening.services.metrics import build_audit_metrics_summary
from app.hardening.services.rule_resolver import HardeningRuleResolver

logger = logging.getLogger(__name__)


def resolve_backup_execution_type(
    profile_id: Optional[UUID], adhoc_rule_ids: Optional[List[UUID]]
) -> ExecutionType:
    if adhoc_rule_ids:
        return ExecutionType.CUSTOM_ADHOC
    return ExecutionType.ASSIGNED_PROFILE if profile_id else ExecutionType.FULL_STANDARD


class BackupAuditService:
    """Procesa y evalúa archivos de respaldo .conf determinando su ámbito real."""

    def __init__(
        self,
        rule_resolver: HardeningRuleResolver,
        pipeline: AuditEvaluationPipeline,
        syntax_provider: Any = None,
        network_normalizer: Any = None,
        repository: Optional[HardeningRepository] = None,
    ):
        self.rule_resolver = rule_resolver
        self.pipeline = pipeline
        self.syntax_provider = syntax_provider
        self.network_normalizer = network_normalizer
        self.repository = repository

    def _build_parser(self) -> FortiOSConfParser:
        return FortiOSConfParser(
            syntax_provider=self.syntax_provider,
            network_normalizer=self.network_normalizer,
        )

    async def evaluate(
        self,
        file_content: str,
        profile_id: Optional[UUID] = None,
        standard: Optional[str] = "CIS",
        adhoc_rule_ids: Optional[List[UUID]] = None,
        target_vdom: Optional[str] = None,
        is_global: bool = False,
    ) -> Dict[str, Any]:
        execution_type = resolve_backup_execution_type(profile_id, adhoc_rule_ids)

        rules = await self.rule_resolver.resolve(
            execution_type=execution_type,
            profile_id=profile_id,
            adhoc_rule_ids=adhoc_rule_ids,
            standard=standard,
        )

        parser = self._build_parser()
        metadata = parser.inspect_metadata(file_content)
        hw_profile: Dict[str, Any] = {}
        fw_version = metadata.version or "Desconocida"

        # 1. Petición explícita de partición VDOM
        is_explicit_partition = (
            bool(metadata.vd_name)
            or (bool(target_vdom) and target_vdom.lower() != "global")
        )
        if is_explicit_partition and not is_global:
            effective_vdom = target_vdom or metadata.vd_name or "root"
            return self._run_offline_scope(
                file_content=file_content,
                parser=parser,
                rules=rules,
                fw_version=fw_version,
                hw_profile=hw_profile,
                metadata=metadata,
                is_global_scope=False,
                target_vdom=effective_vdom,
                scope_label="VDOM",
            )

        # 2. Petición explícita de Chasis Maestro (Global únicamente)
        is_user_requesting_global_only = is_global or (
            bool(target_vdom) and target_vdom.lower() == "global"
        )
        is_pure_global_dump = (
            metadata.is_global_dump
            and not metadata.is_chassis_full
            and not metadata.vdom_enabled
        )

        if is_user_requesting_global_only or is_pure_global_dump:
            return self._run_offline_scope(
                file_content=file_content,
                parser=parser,
                rules=rules,
                fw_version=fw_version,
                hw_profile=hw_profile,
                metadata=metadata,
                is_global_scope=True,
                target_vdom="global",
                scope_label="GLOBAL",
            )

        # 3. Volcado Integral Completo (Global + cada VDOM detectado)
        return self._evaluate_full_backup(
            file_content=file_content,
            parser=parser,
            rules=rules,
            fw_version=fw_version,
            hw_profile=hw_profile,
            metadata=metadata,
        )

    def _run_offline_scope(
        self,
        file_content: str,
        parser: FortiOSConfParser,
        rules: Any,
        fw_version: str,
        hw_profile: Any,
        metadata: BackupMetadata,
        is_global_scope: bool,
        target_vdom: str,
        scope_label: str,
        precomputed_tree: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        applicable, na_findings = self.pipeline.filter_rules(
            rules=rules,
            fw_version=fw_version,
            hw_profile=hw_profile,
            is_global_scope=is_global_scope,
        )

        parse_result = parser.parse(
            raw_text=file_content,
            rules=applicable,
            target_vdom=target_vdom,
            precomputed_tree=precomputed_tree,
            precomputed_metadata=metadata,
        )

        result = self.pipeline.run(
            applicable_rules=applicable,
            parsed_config=parse_result.cmdb_dump,
            preliminary_findings=na_findings,
            fw_version=fw_version,
        )

        rule_scopes = {rule.id: rule.scope for rule in rules}
        return {
            "device_info": {
                "model": metadata.model or "FortiGate",
                "firmware_version": fw_version,
                "build": metadata.build,
                "vdom_enabled": metadata.vdom_enabled,
                "vdom_evaluated": target_vdom,
                "scope_evaluated": scope_label,
            },
            "score": result.score,
            "overall_score": result.score,
            "total_passed": result.total_passed,
            "total_partial": result.total_partial,
            "total_failed": result.total_failed,
            "total_not_applicable": result.total_not_applicable,
            "total_rules_evaluated": result.total_rules_evaluated,
            "findings": [
                {
                    **finding,
                    "scope": rule_scopes.get(finding["rule_id"], finding.get("scope")),
                    "partition_name": None if is_global_scope else target_vdom,
                }
                for finding in result.all_findings
            ],
            "global_report": None,
            "vdom_reports": [],
        }

    def _evaluate_full_backup(
        self,
        file_content: str,
        parser: FortiOSConfParser,
        rules: Any,
        fw_version: str,
        hw_profile: Any,
        metadata: BackupMetadata,
    ) -> Dict[str, Any]:
        candidate_vdoms = parser.inspect_vdom_names(file_content)
        target_cli_blocks = parser.collect_target_cli_blocks(rules)
        precomputed_tree = parser.parse_targeted_tree(
            file_content, target_blocks=target_cli_blocks
        )

        global_summary = self._run_offline_scope(
            file_content=file_content,
            parser=parser,
            rules=rules,
            fw_version=fw_version,
            hw_profile=hw_profile,
            metadata=metadata,
            is_global_scope=True,
            target_vdom="global",
            scope_label="GLOBAL",
            precomputed_tree=precomputed_tree,
        )

        scores = [global_summary["score"]]
        all_findings = list(global_summary["findings"])
        vdom_reports: List[Dict[str, Any]] = []

        applicable_vdom, na_vdom = self.pipeline.filter_rules(
            rules=rules,
            fw_version=fw_version,
            hw_profile=hw_profile,
            is_global_scope=False,
        )
        rule_scopes = {rule.id: rule.scope for rule in rules}

        for vdom_name in candidate_vdoms:
            parse_vdom = parser.parse(
                raw_text=file_content,
                rules=applicable_vdom,
                target_vdom=vdom_name,
                precomputed_tree=precomputed_tree,
                precomputed_metadata=metadata,
            )

            res_vdom = self.pipeline.run(
                applicable_rules=applicable_vdom,
                parsed_config=parse_vdom.cmdb_dump,
                preliminary_findings=na_vdom,
                fw_version=fw_version,
            )

            scores.append(res_vdom.score)
            scoped_findings = [
                {
                    **finding,
                    "scope": rule_scopes.get(finding["rule_id"], finding.get("scope")),
                    "partition_name": vdom_name,
                }
                for finding in res_vdom.all_findings
            ]
            all_findings.extend(scoped_findings)

            vdom_reports.append({
                "vdom_name": vdom_name,
                "score": res_vdom.score,
                "total_passed": res_vdom.total_passed,
                "total_partial": res_vdom.total_partial,
                "total_failed": res_vdom.total_failed,
                "total_not_applicable": res_vdom.total_not_applicable,
                "findings": scoped_findings,
            })

        if not vdom_reports:
            return global_summary

        metrics = build_audit_metrics_summary(all_findings, scores)

        return {
            "device_info": {
                "model": metadata.model or "FortiGate",
                "firmware_version": fw_version,
                "build": metadata.build,
                "vdom_enabled": True,
                "vdom_evaluated": "ALL",
                "scope_evaluated": "FULL_BACKUP",
            },
            **metrics,
            "findings": all_findings,
            "global_report": {
                "score": global_summary["score"],
                "total_passed": global_summary["total_passed"],
                "total_partial": global_summary["total_partial"],
                "total_failed": global_summary["total_failed"],
                "total_not_applicable": global_summary["total_not_applicable"],
                "findings": global_summary["findings"],
            },
            "vdom_reports": vdom_reports,
        }

    # =========================================================================
    # AUDITORÍA PERSISTIDA DE DISPOSITIVOS REGISTRADOS (SNAPSHOTS)
    # =========================================================================

    def _require_repository(self) -> HardeningRepository:
        if self.repository is None:
            raise RuntimeError("BackupAuditService requiere un repositorio para persistir reportes.")
        return self.repository

    @staticmethod
    def _match_file_partitions(
        file_vdoms: List[str], partition_targets: List[Tuple[UUID, str]]
    ) -> List[Tuple[UUID, str]]:
        """Asocia cada VDOM del archivo con la partición registrada (comparación sin mayúsculas)."""
        by_name = {name.casefold(): (partition_id, name) for partition_id, name in partition_targets}
        unknown = [vdom for vdom in file_vdoms if vdom.casefold() not in by_name]
        if unknown:
            raise InvalidExecutionPayloadException(
                "El archivo contiene particiones no registradas en el dispositivo: "
                + ", ".join(sorted(unknown))
            )
        return [by_name[vdom.casefold()] for vdom in file_vdoms]

    async def audit_device_backup(
        self,
        file_content: str,
        device_id: UUID,
        partition_targets: List[Tuple[UUID, str]],
        has_partitions_enabled: bool,
        profile_id: Optional[UUID] = None,
        standard: Optional[str] = "CIS",
        adhoc_rule_ids: Optional[List[UUID]] = None,
        executed_by: Optional[UUID] = None,
        commit: bool = True,
        persist: bool = False,
    ) -> Dict[str, Any]:
        repository = self._require_repository()
        execution_type = resolve_backup_execution_type(profile_id, adhoc_rule_ids)
        rules = await self.rule_resolver.resolve(
            execution_type=execution_type,
            profile_id=profile_id,
            adhoc_rule_ids=adhoc_rule_ids,
            standard=standard,
        )

        parser = self._build_parser()
        metadata = parser.inspect_metadata(file_content)
        hw_profile: Dict[str, Any] = {}
        fw_version = metadata.version

        registered_targets = (
            partition_targets
            if has_partitions_enabled
            else [
                (partition_id, "root" if name.casefold() == "default" else name)
                for partition_id, name in partition_targets
            ]
        )
        targets = self._match_file_partitions(
            parser.inspect_vdom_names(file_content), registered_targets
        )
        if not targets:
            raise InvalidExecutionPayloadException(
                "El archivo no contiene VDOMs para auditar en un dispositivo particionado."
            )

        target_cli_blocks = parser.collect_target_cli_blocks(rules)
        precomputed_tree = parser.parse_targeted_tree(
            file_content, target_blocks=target_cli_blocks
        )

        common = dict(
            file_content=file_content,
            parser=parser,
            rules=rules,
            fw_version=fw_version,
            hw_profile=hw_profile,
            metadata=metadata,
            precomputed_tree=precomputed_tree,
        )
        global_summary = self._run_offline_scope(
            **common, is_global_scope=True, target_vdom="global", scope_label="GLOBAL"
        )
        scope_results: List[Tuple[Optional[UUID], Optional[str], Dict[str, Any]]] = [
            (None, None, global_summary)
        ]
        all_findings = [
            {**finding, "partition_id": None, "partition_name": None}
            for finding in global_summary["findings"]
        ]

        for partition_id, partition_name in targets:
            summary = self._run_offline_scope(
                **common, is_global_scope=False, target_vdom=partition_name, scope_label="VDOM"
            )
            scope_results.append((partition_id, partition_name, summary))
            all_findings.extend(
                {**finding, "partition_id": partition_id, "partition_name": partition_name}
                for finding in summary["findings"]
            )

        scores = [summary["score"] for _, _, summary in scope_results if summary["findings"]]
        metrics = build_audit_metrics_summary(all_findings, scores)
        consolidated_score = metrics["overall_score"] if scores else global_summary["score"]

        report_data: Dict[str, Any] = dict(
            device_id=device_id,
            partition_id=None,
            execution_type=execution_type,
            profile_id=profile_id,
            firmware_version_evaluated=fw_version,
            score=consolidated_score,
            total_passed=metrics["total_passed"],
            total_partial=metrics["total_partial"],
            total_failed=metrics["total_failed"],
            total_not_applicable=metrics["total_not_applicable"],
            findings_data=all_findings,
            executed_by=executed_by,
            rules=rules,
        )
        master_report = (
            await repository.save_audit_report(**report_data, commit=commit)
            if persist
            else await repository.build_audit_report(**report_data)
        )

        findings_by_partition: Dict[Optional[UUID], List[Any]] = {}
        for finding in master_report.findings:
            findings_by_partition.setdefault(finding.partition_id, []).append(finding)

        return {
            "id": master_report.id,
            "device_id": device_id,
            "execution_type": execution_type,
            "profile_id": profile_id,
            "firmware_version_evaluated": fw_version,
            "overall_score": master_report.score,
            "global_chassis_report": {
                "id": master_report.id,
                "device_id": device_id,
                "partition_id": None,
                "execution_type": execution_type,
                "profile_id": profile_id,
                "profile_name": getattr(master_report, "profile_name", None),
                "firmware_version_evaluated": fw_version,
                **_summary_metrics(global_summary),
                "executed_at": master_report.executed_at,
                "executed_by": executed_by,
                "findings": findings_by_partition.get(None, []),
            },
            "partition_reports": [
                {
                    "partition_id": partition_id,
                    "report_id": master_report.id,
                    "partition_name": partition_name,
                    **_summary_metrics(summary),
                    "findings": findings_by_partition.get(partition_id, []),
                }
                for partition_id, partition_name, summary in scope_results[1:]
            ],
            "executed_at": master_report.executed_at,
            "executed_by": executed_by,
        }

    async def audit_partition_backup(
        self,
        file_content: str,
        device_id: UUID,
        partition_id: UUID,
        partition_name: str,
        profile_id: Optional[UUID] = None,
        standard: Optional[str] = "CIS",
        adhoc_rule_ids: Optional[List[UUID]] = None,
        executed_by: Optional[UUID] = None,
    ) -> AuditReport:
        repository = self._require_repository()
        execution_type = resolve_backup_execution_type(profile_id, adhoc_rule_ids)
        rules = await self.rule_resolver.resolve(
            execution_type=execution_type,
            profile_id=profile_id,
            adhoc_rule_ids=adhoc_rule_ids,
            standard=standard,
        )

        parser = self._build_parser()
        metadata = parser.inspect_metadata(file_content)
        matched_name = next(
            (
                vdom
                for vdom in parser.inspect_vdom_names(file_content)
                if vdom.casefold() == partition_name.casefold()
            ),
            None,
        )
        if matched_name is None:
            raise InvalidExecutionPayloadException(
                f"El archivo no contiene la partición '{partition_name}'."
            )

        summary = self._run_offline_scope(
            file_content=file_content,
            parser=parser,
            rules=rules,
            fw_version=metadata.version,
            hw_profile={},
            metadata=metadata,
            is_global_scope=False,
            target_vdom=matched_name,
            scope_label="VDOM",
        )
        return await repository.build_audit_report(
            device_id=device_id,
            partition_id=partition_id,
            execution_type=execution_type,
            profile_id=profile_id,
            firmware_version_evaluated=metadata.version,
            score=summary["score"],
            total_passed=summary["total_passed"],
            total_partial=summary["total_partial"],
            total_failed=summary["total_failed"],
            total_not_applicable=summary["total_not_applicable"],
            findings_data=[
                {**finding, "partition_id": partition_id, "partition_name": matched_name}
                for finding in summary["findings"]
            ],
            executed_by=executed_by,
            rules=rules,
        )


def _summary_metrics(summary: Dict[str, Any]) -> Dict[str, Any]:
    return {
        key: summary[key]
        for key in (
            "score",
            "total_passed",
            "total_partial",
            "total_failed",
            "total_not_applicable",
        )
    }