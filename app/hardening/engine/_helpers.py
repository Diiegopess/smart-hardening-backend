# app/hardening/engine/_helpers.py
"""Utilidades compartidas de evaluación y caché SemVer para el motor de hardening."""

from functools import lru_cache
from typing import Any, Dict, Iterator, Literal, Optional, Tuple

from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version


def extract_path(data: Dict[str, Any], path: str) -> Tuple[bool, Any]:
    if path in data:
        return True, data[path]
    current: Any = data
    for part in path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return False, None
    return True, current


def walk_check_nodes(checks: Any, *, include_collections: bool = False) -> Iterator[Dict[str, Any]]:
    if not isinstance(checks, list):
        return
    for node in checks:
        if not isinstance(node, dict):
            continue
        yield node
        if "checks" in node:
            yield from walk_check_nodes(node["checks"], include_collections=include_collections)
        elif include_collections and node.get("operator") == "collection_any":
            yield from walk_check_nodes([node.get("value")], include_collections=True)
        elif include_collections and node.get("operator") == "switch":
            cases = node.get("value")
            if isinstance(cases, list):
                for case in cases:
                    if isinstance(case, dict):
                        yield from walk_check_nodes([case.get("when"), case.get("then")], include_collections=True)
        elif include_collections and node.get("operator") in {
            "unique_by", "referenced_by", "references_resolve", "references_subset"
        }:
            config = node.get("value")
            if isinstance(config, dict):
                yield from walk_check_nodes(
                    [config.get("check"), config.get("prerequisite")], include_collections=True
                )


def read_rule_attr(rule: Any, attr: str, default: Any = None) -> Any:
    """Lee un atributo o clave de forma segura desde un diccionario o modelo."""
    if isinstance(rule, dict):
        return rule.get(attr, default)
    return getattr(rule, attr, default)


def extract_rule_spec(rule: Any) -> Dict[str, Any]:
    """Obtiene una copia superficial de la especificación sin mutar el objeto original."""
    if isinstance(rule, dict):
        spec = rule.get("rule_spec") or rule.get("condition") or (rule if "checks" in rule else {})
    else:
        spec = getattr(rule, "rule_spec", None) or {}
    return dict(spec) if isinstance(spec, dict) else {}


def extract_rule_target(rule: Any) -> str:
    """Resuelve target_entity / target_endpoint / required_endpoint en la regla o su spec."""
    spec = extract_rule_spec(rule)
    for source in (rule, spec):
        for key in ("target_entity", "target_endpoint", "required_endpoint", "entity"):
            val = read_rule_attr(source, key)
            if val:
                return str(val).strip()
    return ""


def extract_rule_entities(rule: Any) -> list[str]:
    spec = extract_rule_spec(rule)
    primary = extract_rule_target(rule)
    nested: set[str] = set()

    def collect(node: Any) -> None:
        if isinstance(node, dict):
            endpoint = node.get("target_endpoint") or node.get("target_entity")
            dependency = node.get("__entity__")
            entities = node.get("entities")
            values = [endpoint, dependency]
            if isinstance(entities, list):
                values.extend(entities)
            nested.update(normalize_entity_key(value) for value in values
                          if isinstance(value, str) and value.strip())
            for value in node.values():
                collect(value)
        elif isinstance(node, list):
            for value in node:
                collect(value)

    collect(spec)
    targets = [primary.strip().lstrip("/")] if primary else []
    primary_key = normalize_entity_key(primary) if primary else ""
    targets.extend(entity for entity in sorted(nested) if entity != primary_key)
    return targets


def filter_auditable_wan_interfaces(interfaces: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        interface for interface in interfaces
        if str(interface.get("type", "")).lower() not in {"tunnel", "vdom-link"}
    ]


def normalize_entity_key(entity: str) -> str:
    """Normaliza rutas REST o alias CLI a una clave canónica con barras."""
    clean = entity.strip().lstrip("/")
    for prefix in ("api/v2/cmdb/", "api/v2/", "cmdb/"):
        if clean.startswith(prefix):
            clean = clean[len(prefix) :]
            break
    return clean.replace(".", "/")


@lru_cache(maxsize=128)
def parse_clean_version(raw_version: str) -> Optional[Version]:
    clean_fw = (
        raw_version.strip()
        .lstrip("vV")
        .split(",", 1)[0]
        .split("-", 1)[0]
    )
    try:
        return Version(clean_fw)
    except InvalidVersion:
        return None


def check_version_bounds(
    firmware: Optional[str], minimum: Any, maximum: Any
) -> Optional[Literal["invalid_firmware", "below_min", "above_max"]]:
    bounds = []
    for name, value in (("min_version", minimum), ("max_version", maximum)):
        parsed = parse_clean_version(str(value)) if value else None
        if value and parsed is None:
            raise ValueError(f"{name} inválida: '{value}'.")
        bounds.append(parsed)
    if bounds[0] is not None and bounds[1] is not None and bounds[0] > bounds[1]:
        raise ValueError("min_version no puede ser mayor que max_version.")
    if not minimum and not maximum:
        return None
    version = parse_clean_version(str(firmware)) if firmware else None
    if version is None:
        return "invalid_firmware"
    if bounds[0] is not None and version < bounds[0]:
        return "below_min"
    if bounds[1] is not None and version > bounds[1]:
        return "above_max"
    return None


@lru_cache(maxsize=128)
def parse_specifier(constraint: str) -> Optional[SpecifierSet]:
    try:
        return SpecifierSet(constraint)
    except Exception:
        return None


def evaluate_version_constraint(actual: Optional[str], constraint: Optional[str]) -> bool:
    """Evalúa restricciones SemVer o comparativas con caché en memoria."""
    if not constraint or constraint == "*":
        return True
    if not actual:
        return False
    ver_obj = parse_clean_version(str(actual))
    spec_obj = parse_specifier(str(constraint).strip())
    if ver_obj is not None and spec_obj is not None:
        return ver_obj in spec_obj
    return str(constraint).strip() in str(actual)


def entity_field_semantics(
    config: Dict[str, Any], firmware: str
) -> Tuple[Dict[str, list[str]], Dict[str, Any]]:
    aliases: Dict[str, list[str]] = {}
    for canonical, names in config.get("field_aliases", {}).items():
        candidates = list(dict.fromkeys([canonical, *names]))
        for name in candidates:
            aliases[name] = candidates

    defaults: Dict[str, Any] = {}
    for entry in config.get("defaults", []):
        if evaluate_version_constraint(firmware, entry.get("version_constraint", "*")):
            defaults.update(entry.get("values", {}))
    return aliases, defaults


def resolve_entity_field(
    data: Dict[str, Any],
    field: str,
    aliases: Dict[str, list[str]],
    defaults: Dict[str, Any],
) -> Tuple[str, Any, bool]:
    candidates = aliases.get(field, [])
    for candidate in [field, *(name for name in candidates if name != field)]:
        found, value = extract_path(data, candidate)
        if found and value is not None:
            return candidate, value, False
    for candidate in [field, *candidates]:
        if candidate in defaults:
            return candidate, defaults[candidate], True
    return field, None, False


def register_dump_variants(cmdb: Dict[str, Any], key: str, payload: Dict[str, Any]) -> None:
    """Registra variantes de rutas REST/CMDB para una entidad en el dump."""
    clean = normalize_entity_key(key)
    variants = {
        clean,
        clean.replace("/", "."),
        f"api/v2/cmdb/{clean}",
        f"api/v2/cmdb/{clean.replace('/', '.')}",
        f"cmdb/{clean}",
        f"cmdb/{clean.replace('/', '.')}",
    }
    for variant in variants:
        cmdb[variant] = payload