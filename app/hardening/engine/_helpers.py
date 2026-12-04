# app/hardening/engine/_helpers.py
"""Utilidades compartidas de evaluación y caché SemVer para el motor de hardening."""

from functools import lru_cache
from typing import Any, Dict, Optional

from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version


def read_rule_attr(rule: Any, attr: str, default: Any = None) -> Any:
    """Lee un atributo o clave de forma segura desde un diccionario o modelo."""
    if isinstance(rule, dict):
        return rule.get(attr, default)
    return getattr(rule, attr, default)


def extract_rule_spec(rule: Any) -> Dict[str, Any]:
    """Obtiene una copia superficial de la especificación sin mutar el objeto original."""
    if isinstance(rule, dict):
        spec = rule.get("rule_spec") or rule.get("condition") or {}
    else:
        spec = getattr(rule, "rule_spec", None) or {}
    return dict(spec) if isinstance(spec, dict) else {}


def extract_rule_target(rule: Any) -> str:
    """Resuelve target_entity / target_endpoint / required_endpoint en la regla o su spec."""
    spec = extract_rule_spec(rule)
    for source in (rule, spec):
        for key in ("target_entity", "target_endpoint", "required_endpoint"):
            val = read_rule_attr(source, key)
            if val:
                return str(val).strip()
    return ""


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