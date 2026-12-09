from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Tuple

from app.hardening.engine._helpers import extract_path, parse_clean_version


def get_nested_value(record: Dict[str, Any], field_path: str) -> Any:
    """Obtiene valores directos o anidados mediante notación de punto (ej. 'http.outbreak-prevention')."""
    return extract_path(record, field_path)[1]


def _to_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, (set, tuple)):
        return list(value)
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return []
        if " " in stripped and not stripped.startswith(("0.0.0.0", "1", "2")):
            return [token.strip() for token in stripped.split() if token.strip()]
        return [stripped]
    return [value]


def _is_multi_item(value: Any) -> bool:
    if isinstance(value, (list, set, tuple)):
        return True
    if isinstance(value, str):
        stripped = value.strip()
        if stripped and " " in stripped and not stripped.startswith(("0.0.0.0", "1", "2")):
            return True
    return False


def _lower_items(value: Any) -> List[str]:
    return [str(x).strip().lower() for x in _to_list(value) if str(x).strip()]


def _normalize_scalar(val: Any) -> Any:
    return val.strip() if isinstance(val, str) else val


def op_equals(observed: Any, expected: Any) -> Tuple[bool, str]:
    obs = _normalize_scalar(observed)
    exp = _normalize_scalar(expected)
    passed = (
        str(obs).lower() == str(exp).lower()
        if (obs is not None and exp is not None)
        else obs == exp
    )
    return passed, f"Esperado '{exp}', encontrado '{obs}'"


def op_not_equals(observed: Any, expected: Any) -> Tuple[bool, str]:
    eq, _ = op_equals(observed, expected)
    return not eq, f"No debía ser '{expected}', encontrado '{observed}'"


def op_is_configured(observed: Any, expected: Any = True) -> Tuple[bool, str]:
    if observed is None:
        configured = False
    elif isinstance(observed, str):
        configured = bool(observed.strip()) and observed.strip().lower() not in {"none", "null", "unset"}
    elif isinstance(observed, (list, dict, set, tuple)):
        configured = len(observed) > 0
    else:
        configured = True

    passed = configured if expected is not False else not configured
    return passed, f"Valor configurado: {configured} (valor='{observed}')"


def op_in(observed: Any, expected: Any) -> Tuple[bool, str]:
    allowed = _to_list(expected)
    obs_list = _to_list(observed)
    if not obs_list:
        return False, f"Valor vacío; se esperaba uno de {allowed}"
    allowed_lower = {str(x).lower() for x in allowed}
    passed = all(str(item).lower() in allowed_lower for item in obs_list)
    return passed, f"Encontrado '{observed}', permitidos {allowed}"


def op_not_in(observed: Any, expected: Any) -> Tuple[bool, str]:
    forbidden_lower = set(_lower_items(expected))
    hits = [item for item in _to_list(observed) if str(item).lower() in forbidden_lower]
    passed = len(hits) == 0
    return (
        passed,
        f"Valores prohibidos detectados: {hits}" if not passed else f"Valor '{observed}' permitido",
    )


def op_contains(observed: Any, expected: Any) -> Tuple[bool, str]:
    exp_low = str(expected).lower()
    if _is_multi_item(observed):
        passed = any(exp_low == item for item in _lower_items(observed))
    else:
        obs_str = "" if observed is None else str(observed).strip().lower()
        passed = bool(obs_str) and (exp_low == obs_str or exp_low in obs_str)
    return passed, f"Debe contener '{expected}', encontrado '{observed}'"


def op_not_contains(observed: Any, expected: Any) -> Tuple[bool, str]:
    has_it, _ = op_contains(observed, expected)
    return not has_it, f"No debe contener '{expected}', encontrado '{observed}'"


def op_contains_any(observed: Any, expected: Any) -> Tuple[bool, str]:
    targets_low = set(_lower_items(expected))
    if _is_multi_item(observed):
        obs_raw = [
            str(x.get("name", "") if isinstance(x, dict) else x).strip()
            for x in _to_list(observed)
        ]
        matched = [item for item in obs_raw if item.lower() in targets_low]
    else:
        obs_str = "" if observed is None else str(observed).strip()
        matched = [obs_str] if obs_str and obs_str.lower() in targets_low else []
    return len(matched) > 0, f"Coincidencias encontradas: {matched} en '{observed}'"


def op_not_contains_any(observed: Any, expected: Any) -> Tuple[bool, str]:
    has_any, _ = op_contains_any(observed, expected)
    return not has_any, f"Elementos prohibidos presentes en '{observed}'" if has_any else "Sin elementos prohibidos"


def op_contains_all(observed: Any, expected: Any) -> Tuple[bool, str]:
    targets = _to_list(expected)
    obs_lower = set(_lower_items(observed))
    missing = [t for t in targets if str(t).lower() not in obs_lower]
    passed = len(missing) == 0
    return (
        passed,
        f"Faltan elementos requeridos: {missing}" if not passed else f"Contiene todos los requeridos: {targets}",
    )


def op_not_starts_with_any(observed: Any, expected: Any) -> Tuple[bool, str]:
    if observed is None:
        return True, "Valor nulo"
    prefixes = _lower_items(expected)
    obs_low = str(observed).strip().lower()
    matched = [p for p in prefixes if obs_low.startswith(p)]
    passed = len(matched) == 0
    return (
        passed,
        f"Inicia con prefijo prohibido {matched}: '{observed}'" if not passed else f"Prefijo válido: '{observed}'",
    )


def op_not_matches(observed: Any, expected: Any) -> Tuple[bool, str]:
    if observed is None:
        return False, "Valor no configurado"
    passed = re.search(str(expected), str(observed)) is None
    return passed, f"El valor no debe coincidir con '{expected}'"


def op_in_range(observed: Any, expected: Any) -> Tuple[bool, str]:
    if observed is None or not isinstance(expected, (list, tuple)) or len(expected) != 2:
        return False, f"Valor '{observed}' fuera de rango {expected}"
    try:
        val = float(observed)
        low, high = float(expected[0]), float(expected[1])
        passed = low <= val <= high
        return passed, f"Valor {observed} en rango [{low}, {high}]: {passed}"
    except (ValueError, TypeError):
        return False, f"Valor no numérico '{observed}' para rango {expected}"


def op_gte(observed: Any, expected: Any) -> Tuple[bool, str]:
    if observed is None:
        return False, f"Valor nulo; se esperaba >= {expected}"
    try:
        passed = float(observed) >= float(expected)
        return passed, f"Valor {observed} >= {expected}: {passed}"
    except (ValueError, TypeError):
        return False, f"Valor no numérico '{observed}' para >= {expected}"


def op_version_gte(observed: Any, expected: Any) -> Tuple[bool, str]:
    expected_version = parse_clean_version(str(expected))
    if expected_version is None:
        raise ValueError(f"versión esperada inválida: '{expected}'")
    observed_version = parse_clean_version(str(observed))
    if observed_version is None:
        return False, f"Versión detectada inválida: '{observed}'"
    passed = observed_version >= expected_version
    return passed, f"Versión detectada '{observed}' >= '{expected}': {passed}"


def normalize_port_ranges(value: Any) -> Tuple[Tuple[int, int, int, int], ...]:
    if isinstance(value, list):
        value = " ".join(str(part) for part in value)
    ranges = []
    for token in str(value if value is not None else "").split():
        destination, separator, source = token.partition(":")

        def bounds(text: str) -> Tuple[int, int]:
            start, dash, end = text.partition("-")
            low, high = int(start), int(end) if dash else int(start)
            if not 0 <= low <= high <= 65535:
                raise ValueError(f"rango de puertos inválido: {text}")
            return low, high

        low, high = bounds(destination)
        source_low, source_high = bounds(source) if separator else (0, 65535)
        ranges.append((low, high, source_low, source_high))
    merged: List[Tuple[int, int, int, int]] = []
    for low, high, source_low, source_high in sorted(set(ranges), key=lambda r: (r[2], r[3], r[0], r[1])):
        if merged and (source_low, source_high) == merged[-1][2:] and low <= merged[-1][1] + 1:
            previous = merged[-1]
            merged[-1] = (previous[0], max(previous[1], high), source_low, source_high)
        else:
            merged.append((low, high, source_low, source_high))
    return tuple(merged)


def op_port_ranges_exclude(observed: Any, expected: Any) -> Tuple[bool, str]:
    try:
        ranges = normalize_port_ranges(observed)
    except ValueError as exc:
        return False, f"Puertos no resolubles: {exc}"
    hits = [port for port in expected if any(low <= port <= high for low, high, _, _ in ranges)]
    return (False, f"Puertos prohibidos: {hits}") if hits else (True, "Sin puertos prohibidos")


OPERATORS_REGISTRY: Dict[str, Callable[[Any, Any], Tuple[bool, str]]] = {
    "equals": op_equals,
    "not_equals": op_not_equals,
    "is_configured": op_is_configured,
    "in": op_in,
    "not_in": op_not_in,
    "contains": op_contains,
    "not_contains": op_not_contains,
    "contains_any": op_contains_any,
    "not_contains_any": op_not_contains_any,
    "contains_all": op_contains_all,
    "not_starts_with_any": op_not_starts_with_any,
    "not_matches": op_not_matches,
    "in_range": op_in_range,
    "gte": op_gte,
    "version_gte": op_version_gte,
    "port_ranges_exclude": op_port_ranges_exclude,
}