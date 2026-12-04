from copy import deepcopy
import json
import logging
from pathlib import Path
import re
from typing import Any, Dict, Optional, Tuple

from app.hardening.engine._helpers import evaluate_version_constraint

logger = logging.getLogger(__name__)


class FortinetSyntaxProvider:
    """
    Resuelve rutas API y parámetros con fortigate_api_endpoints.json
    y normaliza entidades (aliases y defaults) usando fortigate_entity_sections.json.
    """

    def __init__(self, profiles_dir: Optional[Path] = None) -> None:
        base_path = (profiles_dir or (Path(__file__).resolve().parent / "profiles")).resolve()
        self._dialects: Dict[str, Any] = self._load_json(base_path / "fortigate_api_endpoints.json")
        entity_profile_path = base_path / "fortigate_entity_sections.json"
        self._entity_sections: Dict[str, Any] = self._load_json(entity_profile_path).get("entities", {})

    @staticmethod
    def _load_json(filepath: Path) -> Dict[str, Any]:
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError) as exc:
            logger.error("[PROVIDER ERROR] No se pudo cargar archivo %s: %s", filepath, exc)
            raise

    def extract_major_minor_branch(self, raw_version: Optional[str]) -> str:
        if not raw_version:
            return self._dialects.get("default_branch", "7.2")

        match = re.search(r"(\d+)\.(\d+)", raw_version)
        if match:
            branch = f"{match.group(1)}.{match.group(2)}"
            supported = self._dialects.get("supported_branches", [])
            if not supported or branch in supported:
                return branch

        return self._dialects.get("default_branch", "7.2")

    def _resolve_entity_config(self, raw_endpoint: str, branch: str) -> Tuple[str, Dict[str, Any], str]:
        clean_ep = raw_endpoint.strip("/").removeprefix("api/v2/").strip("/")
        stripped_key = clean_ep.removeprefix("cmdb/").removeprefix("monitor/").strip("/")
        entities = self._dialects.get("entities", {})

        conf = entities.get(stripped_key) or entities.get(clean_ep)
        if not conf:
            for item in entities.values():
                def_ep = item.get("endpoint", "").strip("/")
                if def_ep == clean_ep or def_ep.removeprefix("cmdb/").removeprefix("monitor/").strip("/") == stripped_key:
                    conf = item
                    break

        if not conf:
            return clean_ep, {}, "vdom"

        endpoint = conf.get("endpoint", clean_ep)
        params = deepcopy(conf.get("params", {}))
        scope_context = conf.get("scope_context", "vdom")

        overrides = conf.get("overrides", {}).get(branch, {})
        if overrides:
            if "endpoint" in overrides:
                endpoint = overrides["endpoint"]
            if "params" in overrides:
                params.update(overrides["params"])
            if "scope_context" in overrides:
                scope_context = overrides["scope_context"]

        return endpoint, params, scope_context

    def get_api_capabilities(
        self, raw_version: Optional[str], device_type: str = "fortigate"
    ) -> Dict[str, Any]:
        if device_type.casefold() != self._dialects.get("device_type", "fortigate"):
            raise ValueError(f"Device type not present in the API catalog: {device_type!r}")

        branch = self.extract_major_minor_branch(raw_version)
        capabilities: Dict[str, Any] = {}

        for entity in self._dialects.get("entities", {}).keys():
            endpoint, params, scope_context = self._resolve_entity_config(entity, branch)
            capabilities[entity] = {
                "endpoint": endpoint,
                "params": params,
                "scope_context": scope_context,
            }

        return capabilities

    def get_entity_scope_context(self, raw_endpoint: str) -> str:
        _, _, scope_context = self._resolve_entity_config(raw_endpoint, branch="7.2")
        return scope_context

    def resolve_endpoint(
        self,
        raw_endpoint: str,
        fortios_version: Optional[str] = None,
        target_vdom: Optional[str] = None,
        has_vdom_enabled: bool = True,
    ) -> Tuple[str, Dict[str, Any], Optional[str]]:
        branch = self.extract_major_minor_branch(fortios_version)
        resolved_ep, params, scope_context = self._resolve_entity_config(raw_endpoint, branch)

        if not has_vdom_enabled or scope_context in ("chassis", "management"):
            effective_vdom: Optional[str] = None
        else:
            effective_vdom = target_vdom

        return resolved_ep, params, effective_vdom

    @staticmethod
    def normalize_entity_key(entity: str) -> str:
        clean = entity.strip().lstrip("/")
        for prefix in ("api/v2/cmdb/", "api/v2/", "cmdb/"):
            if clean.startswith(prefix):
                clean = clean[len(prefix):]
                break
        return clean.replace(".", "/")

    def normalize_payload(
        self,
        entity_key: str,
        payload: Any,
        fw_version: Optional[str] = None,
    ) -> Any:
        """Aplica aliases e inyecta defaults según versión sobre cualquier payload (Live o Backup)."""
        norm_key = self.normalize_entity_key(entity_key)
        cfg = self._entity_sections.get(norm_key)
        if not cfg or not isinstance(payload, (dict, list)):
            return payload

        version_to_check = fw_version or "7.2.0"
        alias_map = {
            alias: canonical
            for canonical, aliases in cfg.get("field_aliases", {}).items()
            for alias in aliases
        }

        defaults: Dict[str, Any] = {}
        for entry in cfg.get("defaults", []):
            constraint = entry.get("version_constraint", "*")
            if evaluate_version_constraint(version_to_check, constraint):
                defaults.update(entry.get("values", {}))

        def _normalize_dict(item: Dict[str, Any]) -> Dict[str, Any]:
            norm = {alias_map.get(k, k): v for k, v in item.items()}
            for k, v in defaults.items():
                if k not in norm:
                    norm[k] = v
            return norm

        if isinstance(payload, dict) and "results" in payload:
            raw_results = payload["results"]
            if isinstance(raw_results, list):
                payload["results"] = [_normalize_dict(i) if isinstance(i, dict) else i for i in raw_results]
            elif isinstance(raw_results, dict):
                payload["results"] = _normalize_dict(raw_results)
            return payload

        if isinstance(payload, list):
            return [_normalize_dict(i) if isinstance(i, dict) else i for i in payload]
        if isinstance(payload, dict):
            return _normalize_dict(payload)
        return payload

    _SERIAL_PATTERN = re.compile(r"^F(?:GT|GVM|G|WF|GR|OSVM|FW)[A-Z0-9]{10,15}$")

    @classmethod
    def normalize_serial_number(cls, value: Optional[str]) -> Optional[str]:
        if not value:
            return None
        candidate = value.strip().strip('"').strip("'").upper()
        if not cls._SERIAL_PATTERN.match(candidate):
            return None
        if sum(char.isdigit() for char in candidate) < 6:
            return None
        return candidate