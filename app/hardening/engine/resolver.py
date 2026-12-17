from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import settings
from app.hardening.engine._helpers import check_version_bounds, parse_clean_version, walk_check_nodes
from app.hardening.models import (
    CheckResult,
    DeterministicRuleResult,
    ItemEvaluation,
)
from app.hardening.engine.operators import (
    OPERATORS_REGISTRY,
    _to_list,
    get_nested_value,
)
from app.hardening.engine.relationships import (
    RELATIONAL_OPERATORS, DuplicateEntityIdentityError, RelationshipChecks,
    validate_relational_check,
)

logger = logging.getLogger(__name__)


def validate_logic(value: Any) -> None:
    logic = str(value).upper()
    if logic not in {"AND", "OR"}:
        raise ValueError(f"Lógica no soportada: '{logic}'")


def validate_quantifier(value: Any) -> None:
    quantifier = str(value).lower()
    if quantifier not in {"all", "any"}:
        raise ValueError(f"Cuantificador no soportado: '{quantifier}'")


def validate_check_node(node: Any, rule_id: str) -> None:
    if not isinstance(node, dict):
        raise ValueError(f"Condición inválida en la regla '{rule_id}'.")
    if "checks" in node:
        validate_logic(node.get("logic", "AND"))
        if not isinstance(node["checks"], list) or not node["checks"]:
            raise ValueError(f"Grupo de condiciones vacío en la regla '{rule_id}'.")
        for child in node["checks"]:
            validate_check_node(child, rule_id)
        return
    if any(key in node for key in ("expected", "forbidden", "all_of", "any_of")):
        raise ValueError(f"La regla '{rule_id}' usa condiciones del formato anterior; debe migrarse.")
    operator = node.get("operator", "equals")
    if operator == "collection_any":
        validate_check_node(node.get("value"), rule_id)
    elif operator == "switch":
        cases = node.get("value")
        if not isinstance(cases, list) or not cases:
            raise ValueError(f"El operador switch requiere casos en la regla '{rule_id}'.")
        for case in cases:
            if not isinstance(case, dict) or set(case) != {"when", "then"}:
                raise ValueError(f"Caso switch inválido en la regla '{rule_id}'.")
            validate_check_node(case["when"], rule_id)
            validate_check_node(case["then"], rule_id)
    elif operator in RELATIONAL_OPERATORS:
        config = validate_relational_check(node)
        for nested in (getattr(config, "check", None), getattr(config, "prerequisite", None)):
            if nested is not None:
                validate_check_node(nested, rule_id)
    elif operator not in OPERATORS_REGISTRY:
        raise ValueError(f"Operador no soportado en la regla '{rule_id}': '{operator}'")
    elif operator == "version_gte" and parse_clean_version(str(node.get("value"))) is None:
        raise ValueError(f"versión esperada inválida en la regla '{rule_id}': '{node.get('value')}'")
    elif operator == "port_ranges_exclude":
        ports = node.get("value")
        if (not isinstance(ports, list) or not ports
            or any(type(port) is not int or not 1 <= port <= 65535 for port in ports)):
            raise ValueError(f"Puertos inválidos en la regla '{rule_id}'.")


class RuleResolver:
    """Evalúa reglas declarativas de cumplimiento apoyándose en el esquema de entidades."""

    def __init__(self) -> None:
        self.entities_spec: Dict[str, Any] = {}

    def evaluate_rule(
        self,
        rule: Dict[str, Any],
        records: List[Dict[str, Any]],
        scope_name: str,
        all_entities_by_scope: Optional[Dict[str, List[Dict[str, Any]]]] = None,
        fw_version: str = "7.4.0",
    ) -> DeterministicRuleResult:
        t0 = time.perf_counter()

        rule_id = str(rule.get("id", "UNKNOWN"))
        title = str(rule.get("title", ""))
        severity = str(rule.get("severity", "MEDIUM"))
        category = str(rule.get("category", "General"))
        entity = str(rule.get("entity", ""))
        requirement = str(rule.get("requirement", ""))
        remediation = str(rule.get("remediation", ""))
        quantifier = str(rule.get("quantifier", "all")).lower()
        validate_quantifier(quantifier)
        if not isinstance(rule.get("checks"), list) or not rule["checks"]:
            raise ValueError(f"La regla '{rule_id}' debe contener condiciones de evaluación.")
        validate_check_node({"logic": rule.get("logic", "AND"), "checks": rule["checks"]}, rule_id)
        if "filter_check" in rule or "precondition_check" in rule:
            raise ValueError(f"La regla '{rule_id}' usa filtros del formato anterior; debe migrarse.")
        if isinstance(rule.get("precondition"), dict) and "operator" in rule["precondition"]:
            raise ValueError(f"La regla '{rule_id}' usa una precondición del formato anterior; debe migrarse.")

        entity_spec = self.entities_spec.get(entity, {}) if isinstance(self.entities_spec, dict) else {}
        entity_type = str(entity_spec.get("entity_type", "collection")).strip().lower()
        id_alias = str(entity_spec.get("id_alias", "")).strip()
        source_records = records
        is_count = rule.get("aggregation") == "count"
        if is_count:
            records = [{"collection_size": len(source_records), "__entity__": entity}]

        def _na_result(notes: str, cause: str) -> DeterministicRuleResult:
            return DeterministicRuleResult(
                rule_id=rule_id,
                title=title,
                severity=severity,
                category=category,
                scope=scope_name,
                entity=entity,
                status="NOT_APPLICABLE",
                compliance_score=100.0,
                total_items_in_scope=len(records),
                evaluated_items_count=0,
                passed_items_count=0,
                failed_items_count=0,
                requirement=requirement,
                remediation_template=remediation,
                eval_ms=(time.perf_counter() - t0) * 1000,
                notes=notes,
                not_applicable_cause=cause,
            )

        min_ver = rule.get("min_version")
        max_ver = rule.get("max_version")
        version_issue = check_version_bounds(fw_version, min_ver, max_ver)
        if version_issue == "invalid_firmware":
            return _na_result(f"No se pudo validar la versión de firmware '{fw_version}'.", "version")
        if version_issue == "below_min":
            return _na_result(f"Firmware {fw_version} anterior a min_version ({min_ver}).", "version")
        if version_issue == "above_max":
            return _na_result(f"Firmware {fw_version} supera max_version ({max_ver}).", "version")

        precondition = rule.get("precondition")
        if precondition and not self._check_precondition(
            precondition, records, all_entities_by_scope or {}
        ):
            return _na_result("Precondición no cumplida; control no aplicable en este estado.", "precondition")

        where_clause = rule.get("where") or {}
        filtered_records = [
            rec for rec in (source_records if is_count else records)
            if self._matches_where(rec, where_clause)
        ]
        if is_count:
            records = [{"collection_size": len(filtered_records), "__entity__": entity}]
            filtered_records = records
        if not filtered_records:
            if quantifier == "any" or rule.get("require_non_empty"):
                return DeterministicRuleResult(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    category=category,
                    scope=scope_name,
                    entity=entity,
                    status="FAILED",
                    compliance_score=0.0,
                    total_items_in_scope=len(records),
                    evaluated_items_count=0,
                    passed_items_count=0,
                    failed_items_count=0,
                    requirement=requirement,
                    remediation_template=remediation,
                    eval_ms=(time.perf_counter() - t0) * 1000,
                    notes="No se encontraron registros que cumplan el criterio mínimo requerido.",
                )
            return _na_result("Sin elementos aplicables tras aplicar filtro 'where'.", "empty")

        logic = str(rule.get("logic", "AND")).upper()
        checks = rule.get("checks", [])
        check_fields = self._collect_check_fields(checks)
        rule_fields = [str(f) for f in rule.get("fields", []) if isinstance(f, str)]
        excerpt_fields = list(dict.fromkeys(["name", *check_fields, *rule_fields]))

        passed_items: List[ItemEvaluation] = []
        failed_items: List[ItemEvaluation] = []
        singleton_score = None
        condition_counts = None
        primary_failed_check = None
        relationships = RelationshipChecks(all_entities_by_scope or {}, entity)

        for idx, rec in enumerate(filtered_records):
            rec_entity = str(rec.get("__entity__", entity))
            rec_spec = self.entities_spec.get(rec_entity, entity_spec)
            rec_type = str(rec_spec.get("entity_type", entity_type)).strip().lower()
            rec_id_alias = str(rec_spec.get("id_alias", id_alias)).strip()

            item_id, item_label = self._extract_item_identity(
                record=rec,
                index=idx,
                fallback_entity=rec_entity,
                scope_name=scope_name,
                entity_type=rec_type,
                id_alias=rec_id_alias,
            )
            try:
                evaluated_checks = [
                    self._evaluate_node(rec, check, relationships) for check in checks
                ]
            except DuplicateEntityIdentityError as exc:
                logger.warning(
                    "No se pudo evaluar la regla %s en el ámbito %s: identidad duplicada.",
                    rule_id, scope_name,
                )
                return _na_result(f"No se pudo evaluar el control: {exc}", "data_error")
            outcomes = [passed for passed, _ in evaluated_checks]
            check_results = [check for _, results in evaluated_checks for check in results]
            item_passed = all(outcomes) if logic == "AND" else any(outcomes)
            if rec_type == "single_record" and len(filtered_records) == 1 and quantifier == "all":
                singleton_score = 100.0 if item_passed else sum(outcomes) * 100.0 / len(outcomes)
                condition_counts = (sum(outcomes), len(outcomes))
                primary_failed_check = next(
                    (check for passed, results in evaluated_checks if not passed
                     for check in results if not check.passed),
                    None,
                )

            excerpt: Dict[str, Any] = {"id": item_id, "__entity__": rec_entity}
            for fname in excerpt_fields:
                val = get_nested_value(rec, fname)
                if val is not None:
                    excerpt[fname] = val

            for chk in check_results:
                if not chk.passed and chk.field and chk.field not in excerpt:
                    val = get_nested_value(rec, chk.field)
                    excerpt[chk.field] = val if val is not None else chk.observed

            evaluation = ItemEvaluation(
                item_id=item_id,
                item_label=item_label,
                passed=item_passed,
                checks=check_results,
                raw_excerpt=excerpt,
            )
            if item_passed:
                passed_items.append(evaluation)
            else:
                failed_items.append(evaluation)

        total_eval = len(filtered_records)
        passed_count = len(passed_items)
        failed_count = len(failed_items)

        if quantifier == "any":
            overall_passed = passed_count > 0
            score = 100.0 if overall_passed else 0.0
        else:
            overall_passed = failed_count == 0
            score = singleton_score if singleton_score is not None else (passed_count / total_eval) * 100.0

        partial_threshold = settings.PARTIAL_COMPLIANCE_THRESHOLD
        status = "PASSED" if overall_passed else (
            "PARTIAL" if score >= partial_threshold else "FAILED"
        )
        rounded_score = round(score, 2)
        # Preserve precision when rounding would cross the configured threshold.
        if (score >= partial_threshold) == (rounded_score >= partial_threshold):
            score = rounded_score

        return DeterministicRuleResult(
            rule_id=rule_id,
            title=title,
            severity=severity,
            category=category,
            scope=scope_name,
            entity=entity,
            status=status,
            compliance_score=score,
            total_items_in_scope=len(records),
            evaluated_items_count=total_eval,
            passed_items_count=passed_count,
            failed_items_count=failed_count,
            condition_counts=condition_counts,
            primary_failed_check=primary_failed_check,
            failed_item_ids=[item.item_id for item in failed_items],
            failed_items_details=failed_items,
            passed_items_details=passed_items,
            passed_items_sample=[item.item_id for item in passed_items[:10]],
            requirement=requirement,
            remediation_template=remediation,
            eval_ms=(time.perf_counter() - t0) * 1000,
        )

    def _collect_check_fields(self, checks: List[Dict[str, Any]]) -> List[str]:
        return [
            str(node["field"]) for node in walk_check_nodes(checks)
            if "checks" not in node and node.get("field")
        ]

    def _check_precondition(
        self,
        precondition: Dict[str, Any],
        current_records: List[Dict[str, Any]],
        all_entities: Dict[str, List[Dict[str, Any]]],
    ) -> bool:
        target_entity = precondition.get("__entity__")
        target_records = all_entities.get(target_entity, []) if target_entity else current_records
        if not target_records:
            return False
        conditions = {k: v for k, v in precondition.items() if k != "__entity__"}
        return any(self._matches_where(rec, conditions) for rec in target_records)

    def _matches_where(self, record: Dict[str, Any], where_clause: Dict[str, Any]) -> bool:
        for raw_key, expected in where_clause.items():
            negate = False
            field_name = raw_key.strip()
            if field_name.endswith("!="):
                negate = True
                field_name = field_name[:-2].strip()

            observed = get_nested_value(record, field_name)
            expected_list = _to_list(expected)
            obs_list = _to_list(observed)

            exp_lower = {str(x).lower() for x in expected_list}
            matched = bool(obs_list) and any(str(o).lower() in exp_lower for o in obs_list)

            if negate and matched:
                return False
            if not negate and not matched:
                return False
        return True

    def _evaluate_node(
        self, record: Dict[str, Any], node: Dict[str, Any], relationships: RelationshipChecks
    ) -> Tuple[bool, List[CheckResult]]:
        if "checks" in node:
            logic = str(node.get("logic", "AND")).upper()
            validate_logic(logic)
            sub_results: List[CheckResult] = []
            outcomes: List[bool] = []

            for child in node["checks"]:
                child_passed, child_checks = self._evaluate_node(record, child, relationships)
                outcomes.append(child_passed)
                sub_results.extend(child_checks)

            if not outcomes:
                return True, sub_results
            passed = all(outcomes) if logic == "AND" else any(outcomes)
            if passed:
                for check in sub_results:
                    if not check.passed:
                        check.contributes_to_failure = False
            return passed, sub_results

        field_name = str(node.get("field", ""))
        operator_name = str(node.get("operator", "equals"))
        expected_val = node.get("value")
        observed_val = get_nested_value(record, field_name) if field_name else record

        if operator_name == "collection_any":
            items = observed_val if isinstance(observed_val, list) else []
            any_matched = any(
                isinstance(entry, dict) and self._evaluate_node(entry, expected_val or {}, relationships)[0]
                for entry in items
            )
            return any_matched, [
                CheckResult(
                    field=field_name,
                    operator=operator_name,
                    expected=expected_val,
                    observed=f"{len(items)} sub-elementos",
                    passed=any_matched,
                    reason="Al menos una entrada cumple la condición" if any_matched else "Ninguna entrada cumple la condición",
                )
            ]

        if operator_name == "switch":
            for case in expected_val:
                if self._evaluate_node(record, case["when"], relationships)[0]:
                    return self._evaluate_node(record, case["then"], relationships)
            return False, [CheckResult(
                field=field_name, operator=operator_name, expected=expected_val,
                observed=observed_val, passed=False,
                reason="No hay un caso aplicable para el valor observado.",
            )]

        if operator_name in RELATIONAL_OPERATORS:
            passed, reason = relationships.evaluate(
                operator_name, record, node,
                lambda item, check: self._evaluate_node(item, check, relationships),
            )
            return passed, [CheckResult(
                field=field_name, operator=operator_name, expected=expected_val,
                observed=reason, passed=passed, reason=reason,
            )]

        op_fn = OPERATORS_REGISTRY.get(operator_name)
        if not op_fn:
            raise ValueError(f"Operador no soportado: '{operator_name}'")

        passed, reason = op_fn(observed_val, expected_val)
        return passed, [
            CheckResult(
                field=field_name,
                operator=operator_name,
                expected=expected_val,
                observed=observed_val,
                passed=passed,
                reason=reason,
            )
        ]

    def _extract_item_identity(
        self,
        record: Dict[str, Any],
        index: int,
        fallback_entity: str = "",
        scope_name: str = "",
        entity_type: str = "collection",
        id_alias: str = "",
    ) -> Tuple[str, str]:
        candidate_keys = [k for k in (id_alias, "policyid", "id", "_id", "name", "interface", "vdom") if k]
        for key in candidate_keys:
            val = record.get(key)
            if val is not None and str(val).strip() != "":
                item_id = str(val).strip()
                label = str(
                    record.get("name")
                    or record.get("comments")
                    or record.get("alias")
                    or item_id
                ).strip()
                return item_id, label

        ent_label = fallback_entity or "registro"
        if entity_type == "single_record":
            clean_id = f"{ent_label}@{scope_name}" if scope_name else ent_label
            return clean_id, f"{ent_label} ({scope_name or 'global'})"

        clean_id = f"{ent_label}_{index + 1}"
        return clean_id, f"Bloque {clean_id}"