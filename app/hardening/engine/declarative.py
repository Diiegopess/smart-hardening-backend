# app/hardening/engine/declarative.py
"""Motor de evaluación declarativa desacoplado con resolución perezosa de aliases/defaults."""

import json
import logging
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote

from app.hardening.engine._helpers import extract_rule_target, normalize_entity_key
from app.hardening.engine.field_resolver import FieldResolution, FieldResolver
from app.hardening.engine.operators import OperatorRegistry
from app.hardening.evidence import is_sensitive_evidence_field, protect_evidence_value
from app.hardening.models import FindingStatus
from app.hardening.strategies.base import RuleResult

logger = logging.getLogger(__name__)

class DeclarativeRuleEngine:
    """Motor de evaluación desacoplado que ejecuta aserciones JSON sobre el dump crudo de FortiOS."""

    def __init__(self, field_resolver: Optional[FieldResolver] = None) -> None:
        self.field_resolver = field_resolver or FieldResolver()

    @staticmethod
    def _extract_nested(data: Dict[str, Any], path: Optional[str]) -> Any:
        if not path:
            return data
        current = data
        for part in path.split("."):
            if isinstance(current, dict):
                current = current.get(part)
            else:
                return None
        return current

    def _resolve_context_data(
        self,
        default_data: Any,
        default_entity_key: str,
        cond_spec: Dict[str, Any],
        raw_dump: Optional[Dict[str, Any]] = None,
        target_path: str = "results",
    ) -> Tuple[Any, str]:
        override_endpoint = cond_spec.get("target_endpoint") or cond_spec.get("target_entity")
        if not override_endpoint or not isinstance(raw_dump, dict):
            return default_data, default_entity_key

        clean_ep = unquote(str(override_endpoint)).strip().lstrip("/")
        payload = raw_dump.get(clean_ep)
        if (
            not isinstance(payload, dict)
            or payload.get("status") == "not_configured"
            or payload.get("unavailable_reason")
        ):
            return None, clean_ep

        extracted = self._extract_nested(payload, target_path)
        return extracted, clean_ep

    def _resolve_field(
        self,
        data: Any,
        field: Optional[str],
        entity_key: str,
        fw_version: str,
        defaulted_fields: Optional[Dict[str, Any]] = None,
    ) -> FieldResolution:
        if not field:
            return FieldResolution("root", data)
        resolution = self.field_resolver.resolve(
            data=data,
            field=field,
            entity_key=entity_key,
            fw_version=fw_version,
        )
        if resolution.is_default and defaulted_fields is not None:
            normalized_entity = normalize_entity_key(entity_key)
            field_path = (
                f"{normalized_entity}.{resolution.field_name}"
                if normalized_entity
                else resolution.field_name
            )
            defaulted_fields[field_path] = resolution.value
        return resolution

    @staticmethod
    def _extract_identifier(item: Any, default_field: str = "name") -> str:
        """Extrae el identificador representativo de un elemento para evitar volcar diccionarios completos."""
        if isinstance(item, dict):
            identifier = (
                item.get(default_field)
                or item.get("name")
                or item.get("id")
                or item.get("policyid")
                or item.get("q_origin_key")
                or item.get("_identifier")
            )
            return str(identifier) if identifier is not None else json.dumps(item, ensure_ascii=False)
        return str(item)

    @classmethod
    def _format_value(cls, value: Any) -> str:
        if value is None:
            return "No configurado / ausente"

        if isinstance(value, list):
            if not value:
                return "[] (Vacío)"
            if any(isinstance(v, dict) for v in value):
                summary = [cls._extract_identifier(item) for item in value]
                return f"{summary} ({len(summary)} configurado{'s' if len(summary) > 1 else ''})"
            if len(value) > 4:
                return f"[{', '.join(map(str, value[:4]))}, ... (+{len(value) - 4} más)]"
            return str(value)

        if isinstance(value, dict):
            if "name" in value:
                return f"'{value['name']}'"
            return json.dumps(value, ensure_ascii=False, indent=2, default=str)

        return str(value)

    @classmethod
    def _format_expected_value(
        cls, operator: str, expected: Any, description: Optional[str] = None
    ) -> str:
        if operator == "not_empty":
            return "Configurado (no vacío)"
        if operator == "is_absent":
            return "Sin elementos configurados"

        value = (
            ", ".join(cls._format_value(item) for item in expected)
            if isinstance(expected, list)
            else cls._format_value(expected)
        )
        if operator == "not_regex_match":
            return description or f"No debe coincidir con el patrón: {value}"
        if operator in {"in", "in_list"}:
            return f"Uno de: {value}"
        if operator == "not_in":
            return f"Ninguno de: {value}"
        if operator == "disjoint_tokens":
            return f"Sin: {value}"
        if operator == "subset_of":
            return f"Solo valores permitidos: {value}"
        if operator == "contains_token":
            return f"Incluir: {value}"
        if operator == "not_contains":
            return f"No incluir: {value}"
        if operator == "gte":
            return f"Al menos {value}"
        if operator == "lte":
            return f"Como máximo {value}"
        if operator == "range_inclusive" and isinstance(expected, list) and len(expected) == 2:
            return f"Entre {expected[0]} y {expected[1]}"
        if operator == "not_equals":
            return f"Distinto de {value}"
        return value

    @classmethod
    def _check_label(cls, check: Dict[str, Any]) -> str:
        if "all_of" in check:
            return " y ".join(cls._check_label(sub) for sub in check["all_of"])
        if "any_of" in check:
            return " o ".join(cls._check_label(alt) for alt in check["any_of"])
        expected = check.get("expected") if "expected" in check else check.get("forbidden")
        return OperatorRegistry.describe(
            check["operator"],
            check.get("field") or "registro",
            expected,
        )

    @classmethod
    def _build_expected_summary(
        cls,
        checks: List[Dict[str, Any]],
        alternatives: Optional[List[Dict[str, Any]]] = None,
    ) -> str:
        lines = [cls._check_label(check) for check in checks]
        if alternatives:
            lines.append(" o ".join(cls._check_label(alt) for alt in alternatives))
        return "\n".join(lines) if lines else "Cumplimiento de la directriz"

    def _check_precondition(
        self,
        data_block: Any,
        precondition: Optional[Dict[str, Any]],
        rule_id: str,
        entity_key: str,
        fw_version: str,
        raw_dump: Optional[Dict[str, Any]] = None,
        target_path: str = "results",
        defaulted_fields: Optional[Dict[str, Any]] = None,
    ) -> Optional[RuleResult]:
        if not precondition:
            return None
        pre_conditions = precondition.get("all_of", [precondition])
        for cond in pre_conditions:
            ctx_data, ctx_entity = self._resolve_context_data(
                data_block,
                entity_key,
                cond,
                raw_dump=raw_dump,
                target_path=target_path,
            )
            if not isinstance(ctx_data, dict):
                reason = (
                    f"Precondición no evaluable: entidad '{ctx_entity}' no disponible o sin datos. "
                    "Regla no aplicable."
                )
                logger.info("Regla '%s' marcada NOT_APPLICABLE por precondición -> %s", rule_id, reason)
                return RuleResult(
                    status=FindingStatus.NOT_APPLICABLE,
                    compliance_score=100.0,
                    current_value=reason,
                    expected_value=self._check_label(cond),
                )

            pre_field = cond.get("field")
            pre_operator = cond.get("operator", "equals")
            pre_expected = cond.get("expected") if "expected" in cond else cond.get("value")
            resolution = self._resolve_field(
                ctx_data, pre_field, ctx_entity, fw_version, defaulted_fields
            )

            if not OperatorRegistry.evaluate(pre_operator, resolution.value, pre_expected):
                reason = (
                    f"Precondición no cumplida: '{resolution.display_name}' es "
                    f"'{self._format_value(resolution.value)}', "
                    f"se requería {self._check_label(cond)}. Regla no aplicable."
                )
                logger.info("Regla '%s' marcada NOT_APPLICABLE por precondición -> %s", rule_id, reason)
                return RuleResult(
                    status=FindingStatus.NOT_APPLICABLE,
                    compliance_score=100.0,
                    current_value=reason,
                    expected_value=self._check_label(cond),
                )
        return None

    def evaluate_rule(
        self,
        rule_meta: Dict[str, Any],
        rule_spec: Dict[str, Any],
        raw_dump: Dict[str, Any],
        firmware_version: str = "7.2.0",
    ) -> RuleResult:
        """Evalúa una regla individual aislando estrictamente su target_entity del dump."""
        target_entity = unquote(extract_rule_target({"rule_spec": rule_spec, **rule_meta})).lstrip("/")
        rule_id = rule_meta.get("id", "UNKNOWN")
        fw_version = str(rule_meta.get("firmware_version") or firmware_version)

        entity_payload = raw_dump.get(target_entity)
        if not entity_payload or not isinstance(entity_payload, dict) or entity_payload.get("status") == "not_configured":
            cli_block = (entity_payload or {}).get("cli_block") or f"config {target_entity.replace('/', ' ')}"
            scope_name = rule_spec.get("partition_name") or rule_meta.get("partition_name") or "GLOBAL"

            return RuleResult(
                status=FindingStatus.NOT_APPLICABLE,
                compliance_score=100.0,
                current_value=f"Sección ausente: '{cli_block}' no declarada en {scope_name}",
                expected_value=f"Bloque '{cli_block}' activo con parámetros requeridos",
            )

        if entity_payload.get("unavailable_reason"):
            return RuleResult(
                status=FindingStatus.NOT_APPLICABLE,
                compliance_score=100.0,
                current_value=str(entity_payload["unavailable_reason"]),
                expected_value="Datos suficientes para evaluar la entidad",
            )

        target_path = rule_spec.get("target_path", "results")
        checks = rule_spec.get("checks", [])
        remediation = rule_spec.get("remediation_cmd")
        defaulted_fields: Dict[str, Any] = {}

        data_block = self._extract_nested(entity_payload, target_path)
        if data_block is None:
            return RuleResult(
                status=FindingStatus.FAILED,
                compliance_score=0.0,
                current_value=f"No se encontró la clave '{target_path}' en los datos de '{target_entity}'",
                expected_value=f"Bloque de datos '{target_path}' presente",
                remediation_cmd=remediation,
            )

        pre_result = self._check_precondition(
            data_block,
            rule_spec.get("precondition"),
            rule_id,
            target_entity,
            fw_version,
            raw_dump=raw_dump,
            target_path=target_path,
            defaulted_fields=defaulted_fields,
        )
        if pre_result is not None:
            pre_result.defaulted_fields = dict(sorted(defaulted_fields.items()))
            return pre_result

        eval_type = rule_spec.get("type", "single_record")
        if eval_type == "single_record":
            result = self._evaluate_single_record(
                data=data_block,
                checks=checks,
                alternatives=rule_spec.get("any_of"),
                remediation=remediation,
                entity_key=target_entity,
                fw_version=fw_version,
                raw_dump=raw_dump,
                target_path=target_path,
                defaulted_fields=defaulted_fields,
            )
        elif eval_type == "collection":
            result = self._evaluate_collection(
                data=data_block,
                checks=checks,
                filter_spec=rule_spec.get("filter"),
                identifier_field=rule_spec.get("identifier_field", "name"),
                remediation=remediation,
                entity_key=target_entity,
                fw_version=fw_version,
                require_non_empty=rule_spec.get("require_non_empty", False),
                defaulted_fields=defaulted_fields,
            )
        else:
            result = RuleResult(
                status=FindingStatus.FAILED,
                compliance_score=0.0,
                current_value=f"Tipo de evaluación no soportado: '{eval_type}'",
            )
        result.defaulted_fields = dict(sorted(defaulted_fields.items()))
        return result

    def _evaluate_with_evidence(
        self,
        node: Dict[str, Any],
        default_data: Any,
        default_entity_key: str,
        fw_version: str,
        raw_dump: Optional[Dict[str, Any]] = None,
        target_path: str = "results",
        defaulted_fields: Optional[Dict[str, Any]] = None,
    ) -> Tuple[bool, List[Dict[str, Any]]]:
        if "all_of" in node:
            observations: List[Dict[str, Any]] = []
            for sub in node["all_of"]:
                matched, sub_observations = self._evaluate_with_evidence(
                    sub,
                    default_data,
                    default_entity_key,
                    fw_version,
                    raw_dump=raw_dump,
                    target_path=target_path,
                    defaulted_fields=defaulted_fields,
                )
                observations.extend(sub_observations)
                if not matched:
                    return False, observations
            return True, observations

        if "any_of" in node:
            observations = []
            for alt in node["any_of"]:
                matched, alt_observations = self._evaluate_with_evidence(
                    alt,
                    default_data,
                    default_entity_key,
                    fw_version,
                    raw_dump=raw_dump,
                    target_path=target_path,
                    defaulted_fields=defaulted_fields,
                )
                observations.extend(alt_observations)
                if matched:
                    return True, observations
            return False, observations

        ctx_data, ctx_entity = self._resolve_context_data(
            default_data,
            default_entity_key,
            node,
            raw_dump=raw_dump,
            target_path=target_path,
        )
        if ctx_data is None:
            return False, []

        field = node.get("field")
        resolution = self._resolve_field(
            ctx_data, field, ctx_entity, fw_version, defaulted_fields
        )
        operator = node["operator"]
        expected = node.get("expected") if "expected" in node else node.get("forbidden", node)
        matched = OperatorRegistry.evaluate(operator, resolution.value, expected)
        expected_display = self._format_expected_value(
            operator, expected, node.get("description")
        )
        if field:
            observation = {
                "field": resolution.display_name,
                "observed": self._format_value(resolution.value),
                "expected": expected_display,
                "matched": matched,
            }
        else:
            observation = {
                "field": "Elemento detectado",
                "observed": (
                    str(
                        resolution.value.get("name")
                        or resolution.value.get("id")
                        or resolution.value.get("_identifier")
                    )
                    if isinstance(resolution.value, dict)
                    and (
                        resolution.value.get("name")
                        or resolution.value.get("id")
                        or resolution.value.get("_identifier")
                    )
                    else "Elemento evaluado"
                ),
                "expected": expected_display,
                "matched": matched,
            }
        return matched, [observation]

    def _evaluate_single_record(
        self,
        data: Any,
        checks: List[Dict[str, Any]],
        alternatives: Optional[List[Dict[str, Any]]],
        remediation: Optional[str],
        entity_key: str,
        fw_version: str,
        raw_dump: Optional[Dict[str, Any]] = None,
        target_path: str = "results",
        defaulted_fields: Optional[Dict[str, Any]] = None,
    ) -> RuleResult:
        total_units = len(checks) + (1 if alternatives else 0)
        passed_units = 0
        violations: List[str] = []
        actual_values: List[str] = []
        expected_values: List[str] = []
        evidence: List[Dict[str, Any]] = []

        for check in checks:
            expected_values.append(self._check_label(check))
            if "any_of" in check or "all_of" in check or check.get("target_endpoint") or check.get("target_entity"):
                ok, observations = self._evaluate_with_evidence(
                    check,
                    data,
                    entity_key,
                    fw_version,
                    raw_dump=raw_dump,
                    target_path=target_path,
                    defaulted_fields=defaulted_fields,
                )
                evidence.append(
                    {"matched": ok, "observations": observations}
                )
                actual_values.extend(
                    f"{observation['field']}: {observation['observed']}"
                    for observation in observations
                )
                if ok:
                    passed_units += 1
                else:
                    violations.append(
                        check.get("description", "No se cumplió la condición configurada.")
                    )
                continue

            field = check.get("field")
            operator = check["operator"]
            expected = check.get("expected") if "expected" in check else check.get("forbidden")
            resolution = self._resolve_field(
                data, field, entity_key, fw_version, defaulted_fields
            )

            actual_line = (
                f"{resolution.display_name}: {self._format_value(resolution.value)}"
            )
            if actual_line not in actual_values:
                actual_values.append(actual_line)

            matched = OperatorRegistry.evaluate(operator, resolution.value, expected)
            if matched:
                passed_units += 1
            else:
                desc = check.get(
                    "description", f"Fallo en campo '{resolution.display_name}'"
                )
                violations.append(
                    f"{desc}\nValor actual ({resolution.display_name}): "
                    f"{self._format_value(resolution.value)}"
                )
            evidence.append(
                {
                    "matched": matched,
                    "observations": [
                        {
                            "field": resolution.display_name,
                            "observed": self._format_value(resolution.value),
                            "expected": self._format_expected_value(
                                operator, expected, check.get("description")
                            ),
                            "matched": matched,
                        }
                    ],
                }
            )

        if alternatives:
            expected_values.append(" o ".join(self._check_label(alt) for alt in alternatives))
            matched, observations = self._evaluate_with_evidence(
                {"any_of": alternatives},
                data,
                entity_key,
                fw_version,
                raw_dump=raw_dump,
                target_path=target_path,
                defaulted_fields=defaulted_fields,
            )
            evidence.append({"matched": matched, "observations": observations})
            actual_values.extend(
                f"{observation['field']}: {observation['observed']}"
                for observation in observations
            )
            if matched:
                passed_units += 1
            else:
                violations.append("Ninguna de las alternativas configuradas se cumplió.")

        score = (passed_units / total_units * 100) if total_units else 100.0
        status = (
            FindingStatus.PASSED
            if passed_units == total_units
            else FindingStatus.FAILED
            if passed_units == 0
            else FindingStatus.PARTIAL
        )

        return RuleResult(
            status=status,
            compliance_score=round(score, 2),
            current_value="\n".join(violations) if violations else "\n".join(actual_values),
            expected_value="\n".join(expected_values),
            remediation_cmd=remediation,
            details={"evidence": evidence} if evidence else None,
        )

    def _filter_collection_items(
        self,
        items: List[Dict[str, Any]],
        filter_spec: Optional[Dict[str, Any]],
        entity_key: str,
        fw_version: str,
        defaulted_fields: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        if not filter_spec:
            return items
        conditions = filter_spec.get("all_of", [filter_spec])
        filtered: List[Dict[str, Any]] = []
        for item in items:
            matches_all = True
            for cond in conditions:
                target_field = cond.get("field")
                expected_val = cond.get("value") if "value" in cond else cond.get("expected")
                operator = cond.get("operator", "equals")
                resolution = self._resolve_field(
                    item, target_field, entity_key, fw_version, defaulted_fields
                )
                if not OperatorRegistry.evaluate(operator, resolution.value, expected_val):
                    matches_all = False
                    break
            if matches_all:
                filtered.append(item)
        return filtered

    def _audit_filtered_items(
        self,
        items: List[Dict[str, Any]],
        checks: List[Dict[str, Any]],
        identifier_field: str,
        entity_key: str,
        fw_version: str,
        defaulted_fields: Optional[Dict[str, Any]] = None,
        evidence_collector: Optional[List[Dict[str, Any]]] = None,
        compliant_evidence_collector: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[int, List[str]]:
        violations: List[str] = []
        compliant_items = 0

        for item in items:
            item_id = self._extract_identifier(item, default_field=identifier_field)
            item_ok = True
            item_observations: List[Dict[str, Any]] = []

            for check in checks:
                matched, observations = self._evaluate_with_evidence(
                    check,
                    item,
                    entity_key,
                    fw_version,
                    defaulted_fields=defaulted_fields,
                )
                item_observations.extend(observations)
                if not matched:
                    item_ok = False
                    desc = check.get(
                        "description", "No se cumplió la condición configurada."
                    )
                    if check.get("field") or "any_of" in check or "all_of" in check:
                        violations.append(f"[{item_id}] {desc}")
                    else:
                        violations.append(f"Elemento no permitido detectado: '{item_id}'")

            if item_ok:
                compliant_items += 1
                if compliant_evidence_collector is not None and item_observations:
                    identifiers = (
                        identifier_field, "name", "id", "policyid",
                        "q_origin_key", "_identifier",
                    )
                    subject_key = next(
                        (
                            key
                            for key in identifiers
                            if not is_sensitive_evidence_field(key)
                            and isinstance(item.get(key), (str, int))
                            and item[key]
                        ),
                        None,
                    )
                    subject = str(item[subject_key]) if subject_key else None
                    safe_observations = []
                    for observation in item_observations:
                        field = observation["field"]
                        observed = protect_evidence_value(field, observation["observed"])
                        sensitive = is_sensitive_evidence_field(field)
                        safe_observations.append({
                            **observation,
                            "observed": observed,
                            "expected": "Valor protegido" if sensitive else observation["expected"],
                        })
                    compliant_evidence_collector.append(
                        {
                            "subject": subject,
                            "subject_label": subject_key,
                            "matched": True,
                            "observations": safe_observations,
                        }
                    )
            elif evidence_collector is not None:
                evidence_collector.append(
                    {
                        "subject": item_id,
                        "subject_label": identifier_field,
                        "matched": False,
                        "observations": item_observations,
                    }
                )

        return compliant_items, violations

    def _evaluate_collection(
        self,
        data: Any,
        checks: List[Dict[str, Any]],
        filter_spec: Optional[Dict[str, Any]],
        identifier_field: str,
        remediation: Optional[str],
        entity_key: str,
        fw_version: str,
        require_non_empty: bool = False,
        defaulted_fields: Optional[Dict[str, Any]] = None,
    ) -> RuleResult:
        if isinstance(data, dict):
            data = [dict(item, _identifier=key) for key, item in data.items() if isinstance(item, dict)]

        if not isinstance(data, list):
            return RuleResult(
                status=FindingStatus.NOT_APPLICABLE,
                compliance_score=100.0,
                current_value="El bloque evaluado no es una lista o colección válida",
            )

        expected_summary = self._build_expected_summary(checks)
        items_to_audit = self._filter_collection_items(
            data, filter_spec, entity_key, fw_version, defaulted_fields
        )

        if not items_to_audit:
            if require_non_empty:
                return RuleResult(
                    status=FindingStatus.FAILED,
                    compliance_score=0.0,
                    current_value="La colección está vacía y la regla exige al menos un elemento configurado",
                    expected_value=f"{expected_summary}\n(mínimo 1 elemento requerido)",
                    remediation_cmd=remediation,
                )
            return RuleResult(
                status=FindingStatus.NOT_APPLICABLE,
                compliance_score=100.0,
                current_value="No se encontraron elementos en la colección que coincidan con el filtro",
                expected_value=expected_summary,
            )

        total_items = len(items_to_audit)
        evidence: List[Dict[str, Any]] = []
        compliant_evidence: List[Dict[str, Any]] = []
        compliant_items, violations = self._audit_filtered_items(
            items_to_audit,
            checks,
            identifier_field,
            entity_key,
            fw_version,
            defaulted_fields,
            evidence_collector=evidence,
            compliant_evidence_collector=compliant_evidence,
        )
        score = (compliant_items / total_items * 100) if total_items else 100.0
        status = (
            FindingStatus.PASSED
            if compliant_items == total_items
            else FindingStatus.FAILED
            if compliant_items == 0
            else FindingStatus.PARTIAL
        )
        if status == FindingStatus.PASSED:
            evidence = compliant_evidence

        if checks and checks[0].get("field") is None and checks[0].get("operator") == "is_absent" and violations:
            configured_names = [self._extract_identifier(i, identifier_field) for i in items_to_audit]
            current_val_text = f"Se encontraron {len(configured_names)} elemento(s) configurado(s): {configured_names}"
        else:
            current_val_text = (
                "\n".join(violations)
                if violations
                else f"Todos los elementos evaluados ({total_items}) cumplen con la directriz"
            )

        return RuleResult(
            status=status,
            compliance_score=round(score, 2),
            current_value=current_val_text,
            expected_value=f"{expected_summary}\n({compliant_items}/{total_items} conformes)",
            remediation_cmd=remediation,
            details={"evidence": evidence} if evidence else None,
        )