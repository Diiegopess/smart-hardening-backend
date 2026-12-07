"""Carga y validación del catálogo de entidades compartido por la auditoría."""

import json
from pathlib import Path
from typing import Any, Dict, Optional

from app.hardening.engine._helpers import normalize_entity_key
from app.infrastructure.integrations.fortinet.schemas import CliSectionConfig


DEFAULT_ENTITY_CATALOG = (
    Path(__file__).resolve().parents[2]
    / "infrastructure"
    / "integrations"
    / "fortinet"
    / "profiles"
    / "fortigate_entity_sections.json"
)


class EntityCatalog:
    def __init__(self, sections: Dict[str, Any]) -> None:
        self.sections: Dict[str, Dict[str, Any]] = {}
        for key, entry in sections.items():
            if not isinstance(entry, dict):
                raise ValueError(f"Configuración inválida para la entidad '{key}'.")
            validation_entry = dict(entry)
            if isinstance(entry.get("defaults"), list):
                validation_entry["defaults"] = [
                    {"version_constraint": "*", **item} if isinstance(item, dict) else item
                    for item in entry["defaults"]
                ]
            CliSectionConfig.model_validate(validation_entry, strict=True)
            normalized = normalize_entity_key(key)
            if normalized in self.sections:
                raise ValueError(f"Entidad duplicada en el catálogo: '{normalized}'.")
            self.sections[normalized] = entry

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "EntityCatalog":
        catalog_path = path or DEFAULT_ENTITY_CATALOG
        raw = json.loads(catalog_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not isinstance(raw.get("entities"), dict):
            raise ValueError(f"Catálogo de entidades inválido: {catalog_path}")
        return cls(raw["entities"])
