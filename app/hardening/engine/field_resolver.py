# app/hardening/engine/field_resolver.py
"""Resolución semántica perezosa (lazy) con caché para aliases y defaults por versión."""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.hardening.engine._helpers import evaluate_version_constraint, normalize_entity_key


@dataclass(frozen=True)
class FieldResolution:
    field_name: str
    value: Any
    is_default: bool = False

    @property
    def display_name(self) -> str:
        return f"{self.field_name} (default)" if self.is_default else self.field_name


class FieldResolver:
    """
    Resuelve valores de campos conservando los nombres crudos del dump CLI/CMDB.
    Orden de búsqueda:
    1. Nombre exacto solicitado por la regla (o ruta anidada con puntos).
    2. Aliases declarados en 'field_aliases' para la entidad en el perfil JSON.
    3. Valor por defecto aplicable según 'version_constraint' en 'defaults'.
    """

    def __init__(
        self,
        sections_profile: Optional[Dict[str, Any]] = None,
        profile_path: Optional[Path] = None,
    ) -> None:
        if sections_profile is None:
            resolved_path = profile_path or (
                Path(__file__).resolve().parents[2]
                / "infrastructure"
                / "integrations"
                / "fortinet"
                / "profiles"
                / "fortigate_entity_sections.json"
            )
            if resolved_path.exists():
                with resolved_path.open("r", encoding="utf-8") as f:
                    sections_profile = json.load(f).get("entities", {})
            else:
                sections_profile = {}

        self.sections_profile: Dict[str, Any] = {
            normalize_entity_key(k): v
            for k, v in sections_profile.items()
            if isinstance(v, dict)
        }
        # Caché de metadatos compilados por (entity_key, fw_version)
        self._entity_meta_cache: Dict[
            Tuple[str, str], Tuple[Dict[str, List[str]], Dict[str, Any]]
        ] = {}
        self._lookup_cache: Dict[Tuple[int, str, str, str], FieldResolution] = {}

    def clear_cache(self) -> None:
        self._lookup_cache.clear()

    def _get_entity_semantics(
        self, entity_key: str, fw_version: str
    ) -> Tuple[Dict[str, List[str]], Dict[str, Any]]:
        norm_entity = normalize_entity_key(entity_key)
        cache_key = (norm_entity, fw_version)
        if cache_key in self._entity_meta_cache:
            return self._entity_meta_cache[cache_key]

        cfg = self.sections_profile.get(norm_entity, {})
        raw_aliases: Dict[str, List[str]] = cfg.get("field_aliases", {})

        bidir_aliases: Dict[str, List[str]] = {}
        for canonical, alias_list in raw_aliases.items():
            full_candidates = list(dict.fromkeys([canonical] + list(alias_list)))
            for candidate in full_candidates:
                bidir_aliases[candidate] = full_candidates

        effective_defaults: Dict[str, Any] = {}
        for entry in cfg.get("defaults", []):
            constraint = entry.get("version_constraint", "*")
            if evaluate_version_constraint(fw_version, constraint):
                effective_defaults.update(entry.get("values", {}))

        self._entity_meta_cache[cache_key] = (bidir_aliases, effective_defaults)
        return bidir_aliases, effective_defaults

    @staticmethod
    def _extract_path(data: Dict[str, Any], path: str) -> Tuple[bool, Any]:
        current: Any = data
        for part in path.split("."):
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return False, None
        return True, current

    def resolve(
        self,
        data: Any,
        field: Optional[str],
        entity_key: str = "",
        fw_version: str = "7.2.0",
    ) -> FieldResolution:
        """Resuelve un campo y conserva si el valor provino del catálogo de defaults."""
        if not field or not isinstance(data, dict):
            return FieldResolution(field or "root", data)

        norm_entity = normalize_entity_key(entity_key) if entity_key else ""
        cache_key = (id(data), norm_entity, fw_version, field)
        if cache_key in self._lookup_cache:
            return self._lookup_cache[cache_key]

        # 1. Búsqueda directa por el nombre exacto de la regla
        found, val = self._extract_path(data, field)
        if found and val is not None:
            result = FieldResolution(field, val)
            self._lookup_cache[cache_key] = result
            return result

        # 2. Búsqueda por aliases declarados en el perfil de la entidad
        aliases_map, defaults_map = self._get_entity_semantics(norm_entity, fw_version)
        candidates = aliases_map.get(field, [])
        for alias in candidates:
            if alias == field:
                continue
            found_alias, alias_val = self._extract_path(data, alias)
            if found_alias and alias_val is not None:
                result = FieldResolution(alias, alias_val)
                self._lookup_cache[cache_key] = result
                return result

        # 3. Fallback a valores por defecto según versión de FortiOS
        for candidate in [field] + candidates:
            if candidate in defaults_map:
                result = FieldResolution(candidate, defaults_map[candidate], True)
                self._lookup_cache[cache_key] = result
                return result

        result = FieldResolution(field, None)
        self._lookup_cache[cache_key] = result
        return result