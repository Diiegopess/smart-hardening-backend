# app/hardening/services/rule_resolver.py
"""Resolución y validación de reglas a evaluar según tipo de ejecución."""

from typing import Any, Dict, List, Optional, Sequence
from uuid import UUID

from app.hardening.engine.compatibility import RuleCompatibilityFilter
from app.hardening.exceptions import InvalidExecutionPayloadException
from app.hardening.models import (
    ExecutionType, FindingStatus, HardeningRule, rule_rationale_from_data,
)
from app.hardening.repository import HardeningRepository
from app.hardening.schemas import AuditConnectionConfig


class HardeningRuleResolver:
    """Resuelve el listado de reglas activas para cualquier modalidad de auditoría."""

    def __init__(self, repository: HardeningRepository):
        self.repository = repository
        self.compatibility = RuleCompatibilityFilter()

    @staticmethod
    def not_applicable(rule: HardeningRule, reason: str) -> Dict[str, Any]:
        return {
            "rule_id": rule.id,
            "rule_code": rule.code,
            "rule_name": rule.name,
            "rule_description": getattr(rule, "description", None),
            "rule_rationale": rule_rationale_from_data(
                {"rule_spec": getattr(rule, "rule_spec", None)}
            ),
            "is_collection": isinstance(getattr(rule, "rule_spec", None), dict)
            and rule.rule_spec.get("type") == "collection",
            "scope": getattr(rule, "scope", None),
            "status": FindingStatus.NOT_APPLICABLE,
            "reason": reason,
            "compliance_score": 100.0,
            "severity": rule.default_severity,
            "current_value": reason,
            "expected_value": str(rule.compatibility),
            "remediation_cmd": None,
        }

    def filter_for_device(
        self,
        rules: Sequence[HardeningRule],
        device: AuditConnectionConfig,
        is_global_scope: bool,
    ) -> tuple[List[HardeningRule], List[Dict[str, Any]]]:
        """Filtra con el snapshot persistido de Device, sin sondeos ni catálogos."""
        applicable: List[HardeningRule] = []
        findings: List[Dict[str, Any]] = []
        hardware = {
            "has_local_disk": device.has_disk,
            "has_dedicated_mgmt": any(i.is_management for i in device.interfaces),
            "hardware_model": device.hardware_model,
            "max_vdoms": device.max_vdoms,
        }
        for rule in rules:
            if not self.compatibility.is_rule_in_scope(rule, is_global_scope):
                continue
            reason = self.compatibility.get_incompatibility_reason(
                rule, device.fortios_version, hardware
            )
            if reason is None and rule.target_entity:
                entity = rule.target_entity.lstrip("/")
                capability = (device.api_capabilities or {}).get(entity)
                if not isinstance(capability, dict) or not capability.get("endpoint"):
                    reason = (
                        f"El recurso '{entity}' no está disponible en api_capabilities "
                        f"persistidas para el firmware {device.fortios_version or 'desconocido'}. "
                        "Sincronice el dispositivo para actualizar sus capacidades."
                    )
            if reason is None:
                applicable.append(rule)
            else:
                findings.append(self.not_applicable(rule, reason))
        return applicable, findings

    @staticmethod
    def _assert_profile_enabled(profile) -> None:
        if not getattr(profile, "is_enabled", True):
            raise InvalidExecutionPayloadException(
                f"El perfil '{profile.name}' está deshabilitado y no puede usarse en auditorías."
            )

    @staticmethod
    def _usable_rules(profile) -> List[HardeningRule]:
        return [r for r in profile.rules if getattr(r, "is_enabled", True)]

    async def resolve(
        self,
        execution_type: ExecutionType,
        profile_id: Optional[UUID] = None,
        adhoc_rule_ids: Optional[List[UUID]] = None,
        standard: Optional[str] = "CIS",
    ) -> Sequence[HardeningRule]:
        profile_rules = None
        target_ids: Sequence[UUID]

        if execution_type == ExecutionType.ASSIGNED_PROFILE:
            if not profile_id:
                raise InvalidExecutionPayloadException("Se requiere 'profile_id' para ejecuciones por perfil asignado.")
            profile = await self.repository.get_profile_by_id(profile_id)
            self._assert_profile_enabled(profile)
            profile_rules = self._usable_rules(profile)
            target_ids = [r.id for r in profile_rules]

        elif execution_type == ExecutionType.FULL_STANDARD:
            if profile_id:
                profile = await self.repository.get_profile_by_id(profile_id)
                self._assert_profile_enabled(profile)
                profile_rules = self._usable_rules(profile)
                target_ids = [r.id for r in profile_rules]
            else:
                rules = await self.repository.get_all_active_rules(standard=standard)
                target_ids = [r.id for r in rules]
                profile_rules = rules

        elif execution_type == ExecutionType.CUSTOM_ADHOC:
            if not adhoc_rule_ids:
                raise InvalidExecutionPayloadException("Se requiere 'adhoc_rule_ids' para un escaneo personalizado.")
            target_ids = adhoc_rule_ids
        else:
            target_ids = []

        if not target_ids:
            raise InvalidExecutionPayloadException("No se encontraron reglas configuradas para ejecutar.")

        rules_to_run = profile_rules if profile_rules is not None else await self.repository.get_rules_by_ids(target_ids)

        if not rules_to_run:
            raise InvalidExecutionPayloadException("Ninguna de las reglas solicitadas existe o está habilitada.")

        if execution_type == ExecutionType.CUSTOM_ADHOC:
            self.compatibility.validate_adhoc_rules(adhoc_rule_ids or [], rules_to_run)

        return rules_to_run