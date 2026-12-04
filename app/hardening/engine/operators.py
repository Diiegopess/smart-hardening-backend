# app/hardening/engine/operators.py
"""Catálogo cerrado de operadores de comparación y formateo para evaluación declarativa."""

import re
from typing import Any, Dict, List, Set, Union

from app.hardening.engine._helpers import evaluate_version_constraint


class OperatorRegistry:
    """Catálogo cerrado de operadores de comparación para evaluación declarativa."""

    DESCRIPTIONS: Dict[str, str] = {
        "equals": "{field} = {expected}",
        "not_equals": "{field} ≠ {expected}",
        "in_list": "{field} en [{expected}]",
        "not_in": "{field} ≠ {expected}",
        "disjoint_tokens": "{field} sin [{expected}]",
        "contains_token": "{field} incluye '{expected}'",
        "not_contains": "{field} no contiene '{expected}'",
        "subset_of": "{field} solo dentro de [{expected}]",
        "gte": "{field} ≥ {expected}",
        "lte": "{field} ≤ {expected}",
        "version_satisfies": "{field} {expected}",
        "not_regex_match": "{field} distinto del patrón {expected}",
        "not_empty": "{field}: configurado (no vacío)",
        "is_absent": "{field}: sin elementos configurados",
        "contains_object": "{field} contiene objeto ({expected})",
        "nested_property_not_in": "{field} sin elementos [{expected}]",
    }

    @staticmethod
    def _to_token_list(value: Any) -> List[str]:
        """Normaliza valores escalares (str/int) o listas a una lista de tokens limpios."""
        if value is None:
            return []
        if isinstance(value, str):
            return [t.strip().strip('"') for t in value.split() if t.strip().strip('"')]
        if isinstance(value, (list, tuple, set)):
            tokens: List[str] = []
            for x in value:
                if x is not None:
                    tokens.extend(OperatorRegistry._to_token_list(x))
            return tokens
        cleaned = str(value).strip().strip('"')
        return [cleaned] if cleaned else []

    @classmethod
    def describe(cls, operator_name: str, field: str, expected: Any) -> str:
        """Traduce cualquier operador y su valor esperado a una expresión legible."""
        if operator_name == "in":
            operator_name = "in_list"

        if operator_name == "range_inclusive" and isinstance(expected, list) and len(expected) == 2:
            return f"{field} entre {expected[0]} y {expected[1]}"

        if operator_name == "not_both_contain" and isinstance(expected, dict):
            spec = expected.get("expected", expected)
            return (
                f"{spec.get('field_a')} y {spec.get('field_b')} no usen "
                f"simultáneamente '{spec.get('target_value')}'"
            )

        if isinstance(expected, list):
            cleaned = [str(v) for v in expected if v not in (None, "")]
            formatted_expected = ", ".join(cleaned) if cleaned else "vacío"
        elif isinstance(expected, dict):
            formatted_expected = ", ".join(f"{k}={v}" for k, v in expected.items())
        elif expected is None:
            formatted_expected = "vacío"
        else:
            formatted_expected = str(expected)

        template = cls.DESCRIPTIONS.get(operator_name, "{field} ({operator}): {expected}")
        return template.format(
            field=field,
            operator=operator_name,
            expected=formatted_expected,
        )

    @staticmethod
    def version_satisfies(actual: Any, constraint: str) -> bool:
        """Valida si una versión actual cumple con una restricción SemVer o comparativa."""
        return evaluate_version_constraint(
            str(actual) if actual is not None else None, constraint
        )

    @staticmethod
    def equals(actual: Any, expected: Any) -> bool:
        if actual is None:
            return expected is None
        return str(actual).strip().lower() == str(expected).strip().lower()

    @staticmethod
    def not_equals(actual: Any, expected: Any) -> bool:
        if actual is None:
            return expected is not None
        return not OperatorRegistry.equals(actual, expected)

    @staticmethod
    def lte(actual: Any, expected: Any) -> bool:
        try:
            return float(actual) <= float(expected)
        except (TypeError, ValueError):
            return False

    @staticmethod
    def gte(actual: Any, expected: Any) -> bool:
        try:
            return float(actual) >= float(expected)
        except (TypeError, ValueError):
            return False

    @staticmethod
    def range_inclusive(actual: Any, expected: List[Any]) -> bool:
        if not isinstance(expected, list) or len(expected) != 2:
            return False
        try:
            value = float(actual)
            return float(expected[0]) <= value <= float(expected[1])
        except (TypeError, ValueError):
            return False

    @staticmethod
    def not_regex_match(actual: Any, expected: str) -> bool:
        if actual is None:
            return False
        try:
            return re.search(expected, str(actual)) is None
        except re.error:
            return False

    @staticmethod
    def in_list(actual: Any, expected_list: List[Any]) -> bool:
        if actual is None or not isinstance(expected_list, list):
            return False
        normalized_list = [str(x).strip().lower() for x in expected_list if x is not None]
        if isinstance(actual, (list, tuple, set)):
            return any(str(item).strip().lower() in normalized_list for item in actual)
        return str(actual).strip().lower() in normalized_list

    @staticmethod
    def not_in(actual: Any, forbidden_list: List[Any]) -> bool:
        """Verifica que el valor actual no se encuentre en la lista de valores prohibidos."""
        if not isinstance(forbidden_list, list):
            return False
        if actual is None or str(actual).strip() == "":
            return False
        normalized_list = {str(x).strip().lower() for x in forbidden_list if x is not None}
        if isinstance(actual, (list, tuple, set)):
            return all(str(item).strip().lower() not in normalized_list for item in actual)
        return str(actual).strip().lower() not in normalized_list

    @staticmethod
    def disjoint_tokens(actual: Union[str, List[str], None], forbidden_tokens: List[str]) -> bool:
        """Comprueba ausencia de tokens prohibidos; un valor ausente no contiene tokens."""
        if not isinstance(forbidden_tokens, list):
            return False
        if actual is None:
            return True
        tokens = OperatorRegistry._to_token_list(actual)
        actual_set: Set[str] = {t.lower() for t in tokens}
        forbidden_set: Set[str] = {str(x).lower().strip() for x in forbidden_tokens if x is not None}
        return actual_set.isdisjoint(forbidden_set)

    @staticmethod
    def contains_token(actual: Union[str, List[str]], expected: str) -> bool:
        if not actual:
            return False
        tokens = [t.lower() for t in OperatorRegistry._to_token_list(actual)]
        return str(expected).lower().strip() in tokens

    @staticmethod
    def not_contains(actual: Any, expected: Any) -> bool:
        if actual is None:
            return False
        if isinstance(actual, (list, tuple, set)):
            return all(str(expected).lower() not in str(item).lower() for item in actual)
        return str(expected).lower() not in str(actual or "").lower()

    @staticmethod
    def not_empty(actual: Any, expected: Any = None) -> bool:
        return actual not in (None, "", [], {}, ())

    @staticmethod
    def is_absent(actual: Any, expected: Any = None) -> bool:
        return actual in (None, "", [], {}, ())

    @staticmethod
    def not_both_contain(actual: Any, expected: Any) -> bool:
        """
        Verifica que dos campos dentro de un registro no contengan simultáneamente el token objetivo.
        Soporta formato anidado (expected={field_a, field_b, target_value}) o directo.
        """
        if not isinstance(actual, dict) or not isinstance(expected, dict):
            return False

        spec = expected.get("expected", expected)
        field_a = spec.get("field_a")
        field_b = spec.get("field_b")
        target = str(spec.get("target_value", "")).lower()

        def contains_token(value: Any) -> bool:
            if isinstance(value, list):
                return any(contains_token(item) for item in value)
            if isinstance(value, dict):
                return any(contains_token(item) for item in value.values())
            return target in str(value).lower().split()

        val_a = actual.get(field_a, "")
        val_b = actual.get(field_b, "")
        return not (contains_token(val_a) and contains_token(val_b))

    @staticmethod
    def contains_object(actual: Any, expected: Any) -> bool:
        if isinstance(actual, dict) and "results" in actual:
            actual = actual["results"]

        if not isinstance(actual, list) or not isinstance(expected, dict):
            return False

        def _matches_expected_kv(item_val: Any, exp_val: Any) -> bool:
            if item_val is None:
                return False
            if isinstance(item_val, (list, tuple, set, str)):
                tokens = {t.lower() for t in OperatorRegistry._to_token_list(item_val)}
                exp_tokens = {t.lower() for t in OperatorRegistry._to_token_list(exp_val)}
                if exp_tokens and exp_tokens.issubset(tokens):
                    return True
            return str(item_val).strip().lower() == str(exp_val).strip().lower()

        return any(
            isinstance(item, dict)
            and all(_matches_expected_kv(item.get(key), value) for key, value in expected.items())
            for item in actual
        )

    @staticmethod
    def nested_property_not_in(actual: Any, forbidden: List[Any]) -> bool:
        if not isinstance(actual, list) or not isinstance(forbidden, list):
            return False
        forbidden_values = {str(value).lower().strip() for value in forbidden if value is not None}
        return all(
            not isinstance(item, dict) or str(item.get("name", "")).lower().strip() not in forbidden_values
            for item in actual
        )

    @staticmethod
    def subset_of(actual: Union[str, List[Any]], allowed_list: List[Any]) -> bool:
        if actual is None or not isinstance(allowed_list, list):
            return False
        tokens = OperatorRegistry._to_token_list(actual)
        if not tokens:
            return True
        actual_set = {t.lower() for t in tokens}
        allowed_set = {str(x).strip().lower() for x in allowed_list if x is not None}
        return actual_set.issubset(allowed_set)

    @classmethod
    def evaluate(cls, operator_name: str, actual: Any, expected: Any) -> bool:
        if operator_name == "in":
            operator_name = "in_list"
        handler = getattr(cls, operator_name, None)
        if not handler or operator_name.startswith("_") or operator_name == "evaluate":
            raise ValueError(f"Operador no soportado por el motor: '{operator_name}'")
        return handler(actual, expected)