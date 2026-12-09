"""Preparación de entidades para la evaluación determinista."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.hardening.engine._helpers import (
    entity_field_semantics,
    extract_rule_entities,
    normalize_entity_key,
    resolve_entity_field,
    walk_check_nodes,
)
from app.hardening.engine.entity_catalog import EntityCatalog


@dataclass(frozen=True)
class FieldResolution:
    field_name: str
    value: Any
    is_default: bool = False

    @property
    def display_name(self) -> str:
        return f"{self.field_name} (default)" if self.is_default else self.field_name


class FieldResolver:
    """Resuelve campos, aliases y defaults aplicables a la versión de firmware."""

    def __init__(
        self,
        sections_profile: Optional[Dict[str, Any]] = None,
        profile_path: Optional[Path] = None,
        catalog: Optional[EntityCatalog] = None,
    ) -> None:
        if catalog is not None and (sections_profile is not None or profile_path is not None):
            raise ValueError("Proporcione un catálogo o un perfil, no ambos.")
        if catalog is None:
            catalog = EntityCatalog(sections_profile) if sections_profile is not None else EntityCatalog.load(profile_path)
        self.sections_profile = catalog.sections
        self._entity_meta_cache: Dict[
            Tuple[str, str], Tuple[Dict[str, List[str]], Dict[str, Any]]
        ] = {}

    def clear_cache(self) -> None:
        self._entity_meta_cache.clear()

    def _get_entity_semantics(
        self, entity_key: str, fw_version: str
    ) -> Tuple[Dict[str, List[str]], Dict[str, Any]]:
        norm_entity = normalize_entity_key(entity_key)
        cache_key = (norm_entity, fw_version)
        if cache_key in self._entity_meta_cache:
            return self._entity_meta_cache[cache_key]

        semantics = entity_field_semantics(self.sections_profile.get(norm_entity, {}), fw_version)
        self._entity_meta_cache[cache_key] = semantics
        return semantics

    def resolve(
        self,
        data: Any,
        field: Optional[str],
        entity_key: str = "",
        fw_version: str = "7.2.0",
    ) -> FieldResolution:
        if not field or not isinstance(data, dict):
            return FieldResolution(field or "root", data)

        norm_entity = normalize_entity_key(entity_key) if entity_key else ""
        aliases_map, defaults_map = self._get_entity_semantics(norm_entity, fw_version)
        return FieldResolution(*resolve_entity_field(data, field, aliases_map, defaults_map))


@dataclass
class PreparedEntities:
    records: List[Dict[str, Any]]
    by_entity: Dict[str, List[Dict[str, Any]]]
    defaulted_fields: Dict[str, Any]
    unavailable_reason: Optional[str]


class EntityRecordExtractor:
    def __init__(self, field_resolver: FieldResolver) -> None:
        self.field_resolver = field_resolver

    def _records(
        self,
        payload: Any,
        entity: str,
        firmware: str,
        defaults: Dict[str, Any],
        used_fields: set[str],
    ) -> List[Dict[str, Any]]:
        spec = self.field_resolver.sections_profile.get(normalize_entity_key(entity), {})
        data = payload.get("results") if isinstance(payload, dict) else None
        if isinstance(data, list):
            records = [item for item in data if isinstance(item, dict)]
        elif isinstance(data, dict):
            if spec.get("entity_type") == "collection":
                if data and all(isinstance(item, dict) for item in data.values()):
                    records = [dict(item, _identifier=key) for key, item in data.items()]
                else:
                    records = [data] if data else []
            else:
                records = [data]
        else:
            records = []

        normalized = []
        aliases = spec.get("field_aliases", {})
        default_names = {
            key for entry in spec.get("defaults", []) for key in entry.get("values", {})
        }
        for record in records:
            copy = dict(record)
            for name in set(aliases) | default_names:
                resolution = self.field_resolver.resolve(record, name, entity, firmware)
                if resolution.value is not None and copy.get(name) is None:
                    copy[name] = resolution.value
                if resolution.is_default and name in used_fields:
                    defaults[f"{entity}.{name}"] = resolution.value
            if copy:
                copy["__entity__"] = entity
                normalized.append(copy)
        return normalized

    def prepare(
        self, rule: Dict[str, Any], parsed_config: Dict[str, Any], firmware: str
    ) -> PreparedEntities:
        entity = rule["entity"]
        names = list(rule.get("entities") or [entity])
        for dependency in extract_rule_entities(rule):
            if dependency not in names:
                names.append(dependency)
        precondition = rule.get("precondition") or {}
        defaults: Dict[str, Any] = {}
        used_fields = {
            node["field"]
            for node in walk_check_nodes(rule.get("checks"), include_collections=True)
            if isinstance(node.get("field"), str)
        }
        used_fields.update(key.removesuffix("!=").strip() for key in rule.get("where", {}))
        used_fields.update(key for key in precondition if key != "__entity__")
        payloads = {
            name: parsed_config.get(name, parsed_config.get(normalize_entity_key(name)))
            for name in names
        }
        unavailable = next(
            (str(payloads[name]["unavailable_reason"]) for name in names
             if isinstance(payloads[name], dict) and payloads[name].get("unavailable_reason")),
            None,
        )
        missing = [name for name in names if name not in parsed_config
                   and normalize_entity_key(name) not in parsed_config]
        if not unavailable and missing:
            unavailable = f"No se obtuvieron datos para: {', '.join(missing)}."
        by_entity = {
            name: self._records(payloads[name], name, firmware, defaults, used_fields)
            for name in names
        }
        records = [
            item for name in (rule.get("entities") or [entity]) for item in by_entity[name]
        ]
        return PreparedEntities(records, by_entity, defaults, unavailable)
