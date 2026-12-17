# app/hardening/services/live_audit_service.py
"""Servicio especializado en auditorías conectadas a firewalls en tiempo real."""

from contextlib import asynccontextmanager
from copy import deepcopy
import logging
from typing import Any, Dict, List, Optional, Tuple
from uuid import UUID

from app.hardening.engine._helpers import (
    extract_rule_entities,
    extract_rule_target,
    filter_auditable_wan_interfaces,
    normalize_entity_key,
    register_dump_variants,
)
from app.hardening.engine.metrics import build_audit_metrics_summary
from app.hardening.engine.partition import filter_partition_resources
from app.hardening.engine.pipeline import AuditEvaluationPipeline
from app.hardening.exceptions import (
    AuditAlreadyRunningException,
    AuditCollectionException,
    InvalidExecutionPayloadException,
)
from app.hardening.models import AuditReport, ExecutionType, HardeningRule
from app.hardening.repository import HardeningRepository
from app.hardening.schemas import AuditConnectionConfig
from app.hardening.services.rule_resolver import HardeningRuleResolver
from app.infrastructure.cache.redis import DeviceOperationLockedError, device_operation_lock
from app.infrastructure.integrations.base import BaseConfigFetcher
from app.infrastructure.integrations.exceptions import IntegrationError, IntegrationHTTPError

logger = logging.getLogger(__name__)


class LiveAuditService:
    """Orquesta la recolección HTTP y la ejecución del pipeline para equipos en vivo."""

    def __init__(
        self,
        repository: HardeningRepository,
        rule_resolver: HardeningRuleResolver,
        pipeline: AuditEvaluationPipeline,
        fetcher: BaseConfigFetcher,
        syntax_provider: Any,
        network_normalizer: Any,
        lock_client: Any = None,
    ):
        self.repository = repository
        self.rule_resolver = rule_resolver
        self.pipeline = pipeline
        self.fetcher = fetcher
        self.syntax_provider = syntax_provider
        self.network_normalizer = network_normalizer
        self.lock_client = lock_client

    @asynccontextmanager
    async def _device_audit_lock(self, device_id: UUID):
        try:
            async with device_operation_lock(
                self.lock_client, device_id, "live_audit"
            ):
                yield
        except DeviceOperationLockedError as exc:
            raise AuditAlreadyRunningException(str(device_id)) from exc

    def _build_endpoint_targets(
        self,
        connection_config: AuditConnectionConfig,
        applicable_rules: List[HardeningRule],
        is_global_scope: bool,
        target_vdom_name: str,
    ) -> Dict[str, Optional[str]]:
        targets: Dict[str, Optional[str]] = {}
        capabilities = connection_config.api_capabilities or {}

        for rule in applicable_rules:
            primary_entity = normalize_entity_key(extract_rule_target(rule))
            for clean_entity in extract_rule_entities(rule):
                if clean_entity in targets:
                    continue
                capability = capabilities.get(clean_entity, {})
                entity_scope = capability.get("scope_context", "vdom")
                if is_global_scope:
                    targets[clean_entity] = (
                        "global" if connection_config.has_vdom_enabled else "root"
                    )
                elif entity_scope not in ("chassis", "management"):
                    targets[clean_entity] = target_vdom_name
                elif normalize_entity_key(clean_entity) != primary_entity:
                    targets[clean_entity] = (
                        "global" if connection_config.has_vdom_enabled else "root"
                    )

        if "network/wan_interface" in targets and "router/static" in capabilities:
            targets.setdefault("router/static", targets["network/wan_interface"])

        return targets

    async def _collect_single_endpoint(
        self,
        connection_config: AuditConnectionConfig,
        entity: str,
        target: Optional[str],
        target_vdom_name: str,
        parsed_config: Dict[str, Any],
        forbidden: set[str],
    ) -> None:
        capabilities = dict(connection_config.api_capabilities or {}) or None
        try:
            payload = await self.fetcher.fetch_endpoints_data(
                host=connection_config.host,
                port=connection_config.port,
                api_token=connection_config.token,
                endpoint_targets={entity: target},
                fortios_version=connection_config.fortios_version,
                serial_number=connection_config.serial_number,
                has_vdom_enabled=connection_config.has_vdom_enabled,
                api_capabilities=capabilities,
                normalize=False,
            )
            parsed_config.update(payload)
        except IntegrationError as exc:
            if isinstance(exc, IntegrationHTTPError) and exc.status_code == 403:
                logger.warning(
                    "Token lacks read permission for %s in VDOM %s",
                    entity,
                    target_vdom_name,
                )
                forbidden.add(entity)
                return
            logger.exception("Error consultando el firewall en VDOM %s", target_vdom_name)
            raise AuditCollectionException(
                target_vdom_name,
                upstream_status=exc.status_code if isinstance(exc, IntegrationHTTPError) else None,
            ) from exc

    async def _resolve_wan_dependencies(
        self,
        connection_config: AuditConnectionConfig,
        endpoint_targets: Dict[str, Optional[str]],
        target_vdom_name: str,
        parsed_config: Dict[str, Any],
        forbidden: set[str],
    ) -> None:
        if "network/wan_interface" not in endpoint_targets or "network/wan_interface" in forbidden:
            return

        capabilities = connection_config.api_capabilities or {}
        wan_target = endpoint_targets.get("network/wan_interface")

        def set_unavailable(reason: str) -> None:
            logger.warning("WAN detection unavailable in VDOM %s: %s", target_vdom_name, reason)
            parsed_config.setdefault("network/wan_interface", {})["unavailable_reason"] = reason

        if "router/static" not in capabilities:
            set_unavailable(
                "Detección WAN indeterminada: falta router/static en las capacidades "
                "persistidas. Sincronice el dispositivo."
            )
            return
        if "router/static" in forbidden:
            set_unavailable(
                "HTTP 403 Forbidden: sin permiso de lectura de router/static para detectar WAN."
            )
            return

        routing = parsed_config.get("router/static")
        if not isinstance(routing, dict) or "results" not in routing:
            logger.error("Missing routing payload for WAN detection in VDOM %s", target_vdom_name)
            raise AuditCollectionException(target_vdom_name)

        routing_view = self._network_view("router/static", routing, connection_config)
        if not self.network_normalizer.requires_sdwan(routing_view):
            return

        if "system/sdwan" not in capabilities:
            set_unavailable(
                "Detección WAN indeterminada: falta system/sdwan en las capacidades "
                "persistidas. Sincronice el dispositivo."
            )
            return
        if "system/sdwan" not in endpoint_targets:
            await self._collect_single_endpoint(
                connection_config, "system/sdwan", wan_target, target_vdom_name, parsed_config, forbidden
            )
        if "system/sdwan" in forbidden:
            set_unavailable(
                "HTTP 403 Forbidden: sin permiso de lectura de system/sdwan para detectar WAN."
            )
            return

        sdwan = parsed_config.get("system/sdwan")
        if not isinstance(sdwan, dict) or "results" not in sdwan:
            logger.error("Missing SD-WAN payload in VDOM %s", target_vdom_name)
            raise AuditCollectionException(target_vdom_name)

    def _network_view(
        self, entity: str, payload: Any, connection_config: AuditConnectionConfig
    ) -> Any:
        if payload is None:
            return None
        return self.syntax_provider.normalize_payload(
            entity, deepcopy(payload), connection_config.fortios_version
        )

    async def _fetch_config(
        self,
        connection_config: AuditConnectionConfig,
        applicable_rules: List[HardeningRule],
        is_global_scope: bool,
        target_vdom_name: str,
    ) -> Tuple[Dict[str, Any], set[str]]:
        if not self.fetcher:
            raise InvalidExecutionPayloadException("Servicio 'fetcher' no disponible.")

        endpoint_targets = self._build_endpoint_targets(
            connection_config, applicable_rules, is_global_scope, target_vdom_name
        )
        parsed_config: Dict[str, Any] = {}
        forbidden: set[str] = set()

        for entity, target in endpoint_targets.items():
            await self._collect_single_endpoint(
                connection_config, entity, target, target_vdom_name, parsed_config, forbidden
            )

        await self._resolve_wan_dependencies(
            connection_config, endpoint_targets, target_vdom_name, parsed_config, forbidden
        )
        return parsed_config, forbidden

    def _filter_readable_rules(
        self,
        applicable: List[HardeningRule],
        parsed_config: Dict[str, Any],
        forbidden: set[str],
        target_vdom_name: str,
        na_findings: List[Dict[str, Any]],
    ) -> List[HardeningRule]:
        readable: List[HardeningRule] = []
        wan_unavailable = parsed_config.get("network/wan_interface", {}).get("unavailable_reason")

        for rule in applicable:
            entity = (rule.target_entity or "").lstrip("/")
            forbidden_dependencies = set(extract_rule_entities(rule)) & forbidden
            if entity == "network/wan_interface" and wan_unavailable:
                na_findings.append(self.rule_resolver.not_applicable(rule, wan_unavailable))
            elif forbidden_dependencies:
                forbidden_entity = sorted(forbidden_dependencies)[0]
                na_findings.append(
                    self.rule_resolver.not_applicable(
                        rule,
                        f"HTTP 403 Forbidden: el token no posee permisos de lectura "
                        f"para el recurso '{forbidden_entity}' en el contexto '{target_vdom_name}'.",
                    )
                )
            else:
                readable.append(rule)
        return readable

    def _ensure_system_status(
        self,
        expanded_cmdb_dump: Dict[str, Any],
        connection_config: AuditConnectionConfig,
    ) -> None:
        existing = expanded_cmdb_dump.get("system/status")
        if isinstance(existing, dict) and isinstance(existing.get("results"), dict):
            if existing["results"].get("version"):
                return
            if connection_config.fortios_version:
                existing["results"]["version"] = connection_config.fortios_version
            return

        status_payload = {
            "http_method": "GET",
            "status": "success",
            "results": {
                "version": connection_config.fortios_version,
                "serial": connection_config.serial_number,
                "model": connection_config.hardware_model,
            },
        }
        register_dump_variants(expanded_cmdb_dump, "system/status", status_payload)

    def _prepare_dump(
        self,
        parsed_config: Dict[str, Any],
        connection_config: AuditConnectionConfig,
        is_global_scope: bool,
        target_vdom_name: str,
        raw_config_provided: bool,
    ) -> Dict[str, Any]:
        scoped_config = parsed_config
        if not is_global_scope:
            scoped_config = {
                entity: {
                    **payload,
                    "results": filter_partition_resources(payload["results"], target_vdom_name),
                }
                if isinstance(payload, dict) and "results" in payload
                else payload
                for entity, payload in parsed_config.items()
            }

        wan_payload = scoped_config.get("network/wan_interface")
        if (
            isinstance(wan_payload, dict)
            and not wan_payload.get("unavailable_reason")
            and (not raw_config_provided or "router/static" in scoped_config)
        ):
            original_wan = parsed_config["network/wan_interface"]
            normalized_wan = self._network_view(
                "network/wan_interface", original_wan, connection_config
            ) if not raw_config_provided else original_wan
            normalized_interfaces = normalized_wan.get("results", [])
            original_interfaces = original_wan.get("results", [])
            if isinstance(normalized_interfaces, dict):
                normalized_interfaces = [normalized_interfaces]
            if isinstance(original_interfaces, dict):
                original_interfaces = [original_interfaces]
            sources: Dict[str, List[Tuple[Dict[str, Any], Dict[str, Any]]]] = {}
            if isinstance(normalized_interfaces, list) and isinstance(original_interfaces, list):
                for normalized, original in zip(normalized_interfaces, original_interfaces):
                    if (
                        isinstance(normalized, dict)
                        and isinstance(original, dict)
                        and isinstance(normalized.get("name"), str)
                    ):
                        sources.setdefault(normalized["name"], []).append((normalized, original))
            candidates = filter_auditable_wan_interfaces(
                self.network_normalizer.select_wan_interfaces(
                    normalized_interfaces,
                    self._network_view("router/static", scoped_config.get("router/static"), connection_config)
                    if not raw_config_provided else scoped_config.get("router/static"),
                    self._network_view("system/sdwan", scoped_config.get("system/sdwan"), connection_config)
                    if not raw_config_provided else scoped_config.get("system/sdwan"),
                    target_vdom=None if is_global_scope else target_vdom_name,
                )
            )
            detection_fields = {
                "detection_method", "confidence", "distance", "priority", "is_preferred"
            }
            # La selección usa una vista normalizada; la evaluación necesita el registro original.
            for index, candidate in enumerate(candidates):
                matches = sources[candidate["name"]]
                source_index = next(
                    i for i, (normalized, _) in enumerate(matches)
                    if all(
                        candidate.get(field) == value
                        for field, value in normalized.items()
                        if field not in detection_fields
                    )
                )
                _, source = matches.pop(source_index)
                candidates[index] = {
                    **source,
                    **{
                        name: candidate[name]
                        for name in detection_fields
                        if name in candidate
                    },
                }
            scoped_config["network/wan_interface"] = {**wan_payload, "results": candidates}
            if not candidates:
                scoped_config["network/wan_interface"]["unavailable_reason"] = (
                    "Salida WAN indeterminada: no hay interfaces vinculadas a rutas por "
                    "defecto utilizables ni indicios WAN suficientes."
                )
        elif isinstance(wan_payload, dict) and isinstance(wan_payload.get("results"), list):
            candidates = filter_auditable_wan_interfaces(wan_payload["results"])
            scoped_config["network/wan_interface"] = {**wan_payload, "results": candidates}
            if not candidates and not wan_payload.get("unavailable_reason"):
                scoped_config["network/wan_interface"]["unavailable_reason"] = (
                    "Salida WAN indeterminada: no hay interfaces WAN utilizables."
                )

        expanded_cmdb_dump: Dict[str, Any] = {}
        for k, v in scoped_config.items():
            if isinstance(v, dict):
                register_dump_variants(expanded_cmdb_dump, k, v)
            else:
                expanded_cmdb_dump[k] = v

        self._ensure_system_status(expanded_cmdb_dump, connection_config)
        return expanded_cmdb_dump

    async def _evaluate_scope(
        self,
        rules: Any,
        connection_config: AuditConnectionConfig,
        is_global_scope: bool,
        target_vdom_name: str,
        raw_config: Optional[Any],
        partition_id: Optional[UUID],
        *,
        include_standalone_root: bool = False,
    ) -> Tuple[Any, List[Dict[str, Any]]]:
        """Evalúa un ámbito sin persistir; etiqueta cada hallazgo con su partición."""
        applicable, na_findings = self.rule_resolver.filter_for_device(
            rules=rules,
            device=connection_config,
            is_global_scope=is_global_scope,
        )
        if include_standalone_root:
            existing_ids = {r.id for r in applicable}
            root_rules, root_na = self.rule_resolver.filter_for_device(
                rules=rules,
                device=connection_config,
                is_global_scope=False,
            )
            applicable.extend(r for r in root_rules if r.id not in existing_ids)
            na_findings.extend(root_na)

        if raw_config is None:
            parsed_config, forbidden = await self._fetch_config(
                connection_config=connection_config,
                applicable_rules=applicable,
                is_global_scope=is_global_scope,
                target_vdom_name=target_vdom_name,
            )
            applicable = self._filter_readable_rules(
                applicable, parsed_config, forbidden, target_vdom_name, na_findings
            )
        else:
            parsed_config = raw_config if isinstance(raw_config, dict) else {}

        expanded_dump = self._prepare_dump(
            parsed_config=parsed_config,
            connection_config=connection_config,
            is_global_scope=is_global_scope,
            target_vdom_name=target_vdom_name,
            raw_config_provided=raw_config is not None,
        )

        result = self.pipeline.run(
            applicable_rules=applicable,
            parsed_config=expanded_dump,
            preliminary_findings=na_findings,
            fw_version=connection_config.fortios_version,
            scope_name="global" if is_global_scope else target_vdom_name,
        )

        findings = [
            {
                **finding,
                "partition_id": None if is_global_scope else partition_id,
                "partition_name": None if is_global_scope else target_vdom_name,
            }
            for finding in result.all_findings
        ]
        return result, findings

    async def _run_scope_audit(
        self,
        rules: Any,
        connection_config: AuditConnectionConfig,
        is_global_scope: bool,
        target_vdom_name: str,
        raw_config: Optional[Any],
        device_id: UUID,
        partition_id: Optional[UUID],
        execution_type: ExecutionType,
        profile_id: Optional[UUID],
        executed_by: Optional[UUID],
    ) -> AuditReport:
        """Auditoría de un único ámbito (chasis o partición); resultado volátil, sin historial."""
        result, findings = await self._evaluate_scope(
            rules=rules,
            connection_config=connection_config,
            is_global_scope=is_global_scope,
            target_vdom_name=target_vdom_name,
            raw_config=raw_config,
            partition_id=partition_id,
        )

        return await self.repository.build_audit_report(
            device_id=device_id,
            partition_id=partition_id,
            execution_type=execution_type,
            profile_id=profile_id,
            firmware_version_evaluated=connection_config.fortios_version,
            score=result.score,
            total_passed=result.total_passed,
            total_partial=result.total_partial,
            total_failed=result.total_failed,
            total_not_applicable=result.total_not_applicable,
            findings_data=findings,
            executed_by=executed_by,
            rules=rules,
        )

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
        async with self._device_audit_lock(device_id):
            rules = await self.rule_resolver.resolve(
                execution_type=execution_type,
                profile_id=profile_id,
                adhoc_rule_ids=adhoc_rule_ids,
                standard=standard,
            )
            return await self._run_scope_audit(
                rules=rules,
                connection_config=connection_config,
                is_global_scope=True,
                target_vdom_name="global",
                raw_config=raw_config,
                device_id=device_id,
                partition_id=None,
                execution_type=execution_type,
                profile_id=profile_id,
                executed_by=executed_by,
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
        async with self._device_audit_lock(parent_device_id):
            rules = await self.rule_resolver.resolve(
                execution_type=execution_type,
                profile_id=profile_id,
                adhoc_rule_ids=adhoc_rule_ids,
                standard=standard,
            )
            return await self._run_scope_audit(
                rules=rules,
                connection_config=connection_config,
                is_global_scope=False,
                target_vdom_name=partition_name,
                raw_config=raw_config,
                device_id=parent_device_id,
                partition_id=partition_id,
                execution_type=execution_type,
                profile_id=profile_id,
                executed_by=executed_by,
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
        if connection_config.has_vdom_enabled and not partition_targets:
            raise InvalidExecutionPayloadException(
                "La auditoria integral requiere VDOM activas. Sincronice las particiones del equipo."
            )

        active_targets = partition_targets if connection_config.has_vdom_enabled else []

        async with self._device_audit_lock(device_id):
            rules = await self.rule_resolver.resolve(
                execution_type=execution_type,
                profile_id=profile_id,
                adhoc_rule_ids=adhoc_rule_ids,
                standard=standard,
            )

            global_result, all_findings = await self._evaluate_scope(
                rules=rules,
                connection_config=connection_config,
                is_global_scope=True,
                target_vdom_name="global",
                raw_config=None,
                partition_id=None,
                include_standalone_root=not connection_config.has_vdom_enabled,
            )
            scope_results: List[Tuple[Optional[UUID], Optional[str], Any]] = [
                (None, None, global_result)
            ]

            for partition_id, partition_name in active_targets:
                partition_conn = connection_config.model_copy(
                    update={"vdom": partition_name, "is_global": False}
                )
                try:
                    result, findings = await self._evaluate_scope(
                        rules=rules,
                        connection_config=partition_conn,
                        is_global_scope=False,
                        target_vdom_name=partition_name,
                        raw_config=None,
                        partition_id=partition_id,
                    )
                except Exception:
                    logger.exception(
                        "Error auditando la partición %s (%s)", partition_name, partition_id
                    )
                    raise
                scope_results.append((partition_id, partition_name, result))
                all_findings.extend(findings)

            metrics = build_audit_metrics_summary(all_findings)
            consolidated_score = metrics["overall_score"]

            report_data: Dict[str, Any] = dict(
                device_id=device_id,
                partition_id=None,
                execution_type=execution_type,
                profile_id=profile_id,
                firmware_version_evaluated=connection_config.fortios_version,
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
                await self.repository.save_audit_report(**report_data, commit=commit)
                if persist
                else await self.repository.build_audit_report(**report_data)
            )

            findings_by_partition: Dict[Optional[UUID], List[Any]] = {}
            for finding in master_report.findings:
                findings_by_partition.setdefault(_finding_partition_id(finding), []).append(finding)

            global_chassis_report = {
                "id": master_report.id,
                "device_id": device_id,
                "partition_id": None,
                "execution_type": execution_type,
                "profile_id": profile_id,
                "profile_name": getattr(master_report, "profile_name", None),
                "firmware_version_evaluated": connection_config.fortios_version,
                **_scope_metrics(global_result),
                "executed_at": master_report.executed_at,
                "executed_by": executed_by,
                "findings": findings_by_partition.get(None, []),
            }

            partition_reports = [
                {
                    "partition_id": partition_id,
                    "report_id": master_report.id,
                    "partition_name": partition_name,
                    **_scope_metrics(result),
                    "findings": findings_by_partition.get(partition_id, []),
                }
                for partition_id, partition_name, result in scope_results[1:]
            ]

            return {
                "id": master_report.id,
                "device_id": device_id,
                "execution_type": execution_type,
                "profile_id": profile_id,
                "firmware_version_evaluated": connection_config.fortios_version,
                "overall_score": master_report.score,
                "global_chassis_report": global_chassis_report,
                "partition_reports": partition_reports,
                "executed_at": master_report.executed_at,
                "executed_by": executed_by,
            }


def _scope_metrics(result: Any) -> Dict[str, Any]:
    return {
        "score": result.score,
        "total_passed": result.total_passed,
        "total_partial": result.total_partial,
        "total_failed": result.total_failed,
        "total_not_applicable": result.total_not_applicable,
    }


def _finding_partition_id(finding: Any) -> Optional[UUID]:
    if isinstance(finding, dict):
        return finding.get("partition_id")
    return getattr(finding, "partition_id", None)