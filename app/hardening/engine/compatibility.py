# app/hardening/engine/compatibility.py
"""Módulo de evaluación de compatibilidad y alcance de reglas de Hardening."""

import logging
from typing import Any, Dict, Optional, Sequence
from uuid import UUID

from app.hardening.engine._helpers import parse_clean_version
from app.hardening.exceptions import InvalidExecutionPayloadException
from app.hardening.models import HardeningRule

logger = logging.getLogger(__name__)


class RuleCompatibilityFilter:
    """Evalúa la compatibilidad de reglas respecto al firmware, hardware y scope."""

    @staticmethod
    def validate_adhoc_rules(
        requested_ids: Sequence[UUID], rules_to_run: Sequence[HardeningRule]
    ) -> None:
        requested = set(requested_ids)
        resolved = {rule.id for rule in rules_to_run}
        missing_ids = sorted(str(rule_id) for rule_id in requested - resolved)
        if missing_ids:
            raise InvalidExecutionPayloadException(
                "No se encontraron todas las reglas ad-hoc solicitadas o están deshabilitadas.",
                details={"missing_rule_ids": missing_ids},
            )

    @staticmethod
    def is_scope_compatible(scope_value: Any, is_global_scope: bool) -> bool:
        """Valida si un ámbito declarado (str o Enum) aplica a Global o VDOM/Partición."""
        if scope_value is None:
            return True

        scope_str = (
            scope_value.value if hasattr(scope_value, "value") else str(scope_value)
        ).upper()

        if scope_str in ("BOTH", "ALL", "GLOBAL_AND_VDOM"):
            return True
        if is_global_scope:
            return scope_str in ("GLOBAL", "SYSTEM", "CHASSIS")
        return scope_str in ("VDOM", "PARTITION", "TRAFFIC")

    @classmethod
    def is_rule_in_scope(cls, rule: HardeningRule, is_global_scope: bool) -> bool:
        return cls.is_scope_compatible(getattr(rule, "scope", None), is_global_scope)

    @staticmethod
    def is_rule_compatible(
        rule: HardeningRule,
        firmware_version: Optional[str],
        hardware_profile: Optional[Dict[str, Any]] = None,
    ) -> bool:
        return (
            RuleCompatibilityFilter.get_incompatibility_reason(
                rule, firmware_version, hardware_profile
            )
            is None
        )

    @staticmethod
    def get_incompatibility_reason(
        rule: HardeningRule,
        firmware_version: Optional[str],
        hardware_profile: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        compat = getattr(rule, "compatibility", {}) or {}

        min_version = compat.get("min_version")
        max_version = compat.get("max_version")
        if min_version or max_version:
            if not firmware_version:
                return "No se pudo determinar la versión del firmware requerida por la regla."
            device_v = parse_clean_version(str(firmware_version))
            min_v = parse_clean_version(str(min_version)) if min_version else None
            max_v = parse_clean_version(str(max_version)) if max_version else None

            if device_v is None:
                logger.warning(
                    "Versión FortiOS inválida '%s'; la regla %s se marca como no aplicable.",
                    firmware_version,
                    getattr(rule, "code", rule.id),
                )
                return f"No se pudo validar la versión de firmware '{firmware_version}'."
            if min_v and device_v < min_v:
                return (
                    f"El firmware {firmware_version} es anterior a la versión mínima "
                    f"requerida ({min_version})."
                )
            if max_v and device_v > max_v:
                return (
                    f"El firmware {firmware_version} supera la versión máxima "
                    f"compatible ({max_version})."
                )

        platforms = compat.get("platforms", [])
        target_platform = str(getattr(rule, "target_platform", "fortigate")).casefold()
        if platforms:
            compatible_platforms = {str(platform).casefold() for platform in platforms}
            if target_platform not in compatible_platforms:
                return (
                    f"La plataforma '{target_platform}' no está entre las compatibles "
                    f"({', '.join(sorted(compatible_platforms))})."
                )

        models = compat.get("hardware_models", [])
        if models:
            model = (hardware_profile or {}).get("hardware_model")
            if not model or model.casefold() not in {str(item).casefold() for item in models}:
                return (
                    f"El modelo de hardware '{model or 'desconocido'}' no es compatible "
                    f"con la regla."
                )

        required_caps = compat.get("required_capabilities", [])
        if required_caps:
            caps = hardware_profile or {}
            missing_caps = [req for req in required_caps if not caps.get(req, False)]
            if missing_caps:
                return (
                    "El hardware no cuenta con las capacidades requeridas: "
                    f"{', '.join(map(str, missing_caps))}."
                )

        return None