# app/hardening/parsers/conf_parser.py
"""Parser universal de FortiOS basado en árbol con extracción cruda bajo demanda."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from app.hardening.engine._helpers import (
    extract_rule_entities,
    filter_auditable_wan_interfaces,
    normalize_entity_key,
    read_rule_attr,
    register_dump_variants,
)
from app.hardening.engine.compatibility import RuleCompatibilityFilter
from app.hardening.engine.entity_catalog import EntityCatalog
from app.hardening.engine.partition import filter_partition_resources
from app.hardening.exceptions import ConfigParsingError
from app.hardening.models import HardeningRule, RuleScope
from app.hardening.parsers.fortios_config_tree import FortiOSConfigTreeParser
from app.hardening.parsers.topology import BackupMetadata, TopologyInspector
from app.infrastructure.integrations.fortinet.normalizers.network_normalizer import (
    FortinetNetworkNormalizer,
)


@dataclass
class ParsedBackupResult:
    metadata: BackupMetadata
    cmdb_dump: Dict[str, Any] = field(default_factory=dict)


class FortiOSConfParser(FortiOSConfigTreeParser):
    """
    Parser agnóstico de sintaxis CLI FortiOS estructurado en árbol en memoria.
    Extrae bloques crudos bajo demanda guiado exclusivamente por el perfil de entidades.
    """

    def __init__(
        self,
        cli_sections_path: Optional[Path] = None,
        network_normalizer: Optional[FortinetNetworkNormalizer] = None,
        topology_inspector: Optional[TopologyInspector] = None,
        sections_profile: Optional[Dict[str, Any]] = None,
        catalog: Optional[EntityCatalog] = None,
        **kwargs,
    ) -> None:
        if catalog is not None and (sections_profile is not None or cli_sections_path is not None):
            raise ValueError("Proporcione un catálogo o un perfil, no ambos.")
        if catalog is None:
            catalog = EntityCatalog(sections_profile) if sections_profile is not None else EntityCatalog.load(cli_sections_path)
        super().__init__(catalog.sections)

        self._network_normalizer = network_normalizer or FortinetNetworkNormalizer()
        self.topology = topology_inspector or TopologyInspector()

        self._synthetic_handlers: Dict[str, Callable[..., Dict[str, Any]]] = {
            "system_status": self._build_status_payload,
            "wan_interface": self._build_wan_payload,
        }

    # --- Delegación de Topología ---

    def has_config_header(self, raw_text: str) -> bool:
        return self.topology.has_config_header(raw_text)

    def inspect_metadata(self, raw_text: str) -> BackupMetadata:
        return self.topology.inspect_metadata(raw_text)

    def inspect_vdom_names(
        self, raw_text: str, metadata: Optional[BackupMetadata] = None
    ) -> List[str]:
        return self.topology.inspect_vdom_names(raw_text, metadata=metadata)

    def detect_evaluation_scopes(
        self, raw_text: str, metadata: Optional[BackupMetadata] = None
    ) -> List[Tuple[str, bool]]:
        return self.topology.detect_evaluation_scopes(raw_text, metadata=metadata)

    def inspect_hostname(
        self, raw_text: str, fallback_tree: Optional[Dict[str, Any]] = None
    ) -> Optional[str]:
        return self.topology.inspect_hostname(raw_text, fallback_tree=fallback_tree)

    def inspect_serial_number(self, raw_text: str, filename: Optional[str] = None) -> Optional[str]:
        return self.topology.inspect_serial_number(raw_text, filename=filename)

    def inspect_interfaces(self, raw_text: str) -> List[Dict[str, Any]]:
        tree = self.parse_targeted_tree(raw_text, target_blocks={"system interface"})
        raw_intfs = (
            tree.get(self.GLOBAL_SCOPE, {}).get("system interface")
            or tree.get("system interface")
            or {}
        )
        results = raw_intfs.get("results", []) if isinstance(raw_intfs, dict) else raw_intfs
        if not isinstance(results, list):
            return []

        interfaces: List[Dict[str, Any]] = []
        for item in results:
            if not isinstance(item, dict):
                continue
            allowaccess = item.get("allowaccess", [])
            if isinstance(allowaccess, str):
                allowaccess = allowaccess.split()
            elif not isinstance(allowaccess, list):
                allowaccess = []

            interfaces.append({
                "name": str(item.get("name", "")),
                "ip": item.get("ip"),
                "type": str(item.get("type", "physical")),
                "vdom": str(item.get("vdom", self.DEFAULT_VDOM)),
                "status": str(item.get("status", "up")),
                "role": item.get("role"),
                "allowaccess": allowaccess,
                "is_management": (
                    item.get("dedicated-to") == "management"
                    or "mgmt" in str(item.get("name", "")).lower()
                ),
            })
        return interfaces

    # --- Utilidades de Búsqueda Estructural ---

    @staticmethod
    def _deep_find(node: Any, target_block: str) -> Optional[Any]:
        if not isinstance(node, (dict, list)):
            return None
        if isinstance(node, dict):
            if target_block in node:
                return node[target_block]
            compact = target_block.replace(" ", "")
            for k, v in node.items():
                if k.replace(" ", "") == compact:
                    return v
                res = FortiOSConfParser._deep_find(v, target_block)
                if res is not None:
                    return res
        elif isinstance(node, list):
            for item in node:
                res = FortiOSConfParser._deep_find(item, target_block)
                if res is not None:
                    return res
        return None

    def _build_entities_map(
        self,
        rules: Optional[Sequence[Union[HardeningRule, Dict[str, Any]]]],
        is_global: bool,
    ) -> Dict[str, Tuple[str, str]]:
        entities_map: Dict[str, Tuple[str, str]] = {}
        if rules:
            for rule in rules:
                scope = read_rule_attr(rule, "scope", RuleScope.VDOM)
                scope_str = (scope.value if hasattr(scope, "value") else str(scope)).upper()
                for entity in extract_rule_entities(rule):
                    norm_key = normalize_entity_key(entity)
                    raw_clean = entity.strip().lstrip("/")
                    prev = entities_map.get(norm_key)
                    entities_map[norm_key] = (
                        ("BOTH", raw_clean) if (prev and prev[0] != scope_str) else (scope_str, raw_clean)
                    )
        else:
            default_scope = "GLOBAL" if is_global else "VDOM"
            for norm_key in self.sections_profile:
                entities_map[norm_key] = (default_scope, norm_key)
        return entities_map

    def collect_target_cli_blocks(
        self, rules: Optional[Sequence[Union[HardeningRule, Dict[str, Any]]]]
    ) -> Optional[Set[str]]:
        """Calcula los bloques CLI necesarios bajo demanda a partir del perfil JSON."""
        if not rules:
            return None

        entities = {
            normalize_entity_key(entity)
            for rule in rules
            for entity in extract_rule_entities(rule)
        }
        return self._cli_blocks_for_entities(entities)

    def _cli_blocks_for_entities(self, entities: Iterable[str]) -> Set[str]:
        target_cli_blocks: Set[str] = set(self.ROOT_CONTAINERS)
        for norm_key in entities:
            entity_cfg = self.sections_profile.get(norm_key, {})
            for cmd in entity_cfg.get("cli_commands", []):
                target_cli_blocks.add(cmd.replace(self.BLOCK_START, "").strip().lower())
            for dep in entity_cfg.get("depends_on_cli", []):
                target_cli_blocks.add(dep.replace(self.BLOCK_START, "").strip().lower())
            if not entity_cfg.get("synthetic_handler"):
                target_cli_blocks.add(norm_key.replace("/", " ").lower())

        return target_cli_blocks

    def _resolve_scope_root(
        self,
        tree: Dict[str, Any],
        metadata: BackupMetadata,
        active_vdom: str,
        is_global_request: bool,
    ) -> Dict[str, Any]:
        if is_global_request:
            return tree.get(self.GLOBAL_SCOPE, tree)
        vdom_section = tree.get("vdom", {})
        vdom_results = vdom_section.get("results", []) if isinstance(vdom_section, dict) else []
        match = next((v for v in vdom_results if str(v.get("name")).lower() == active_vdom.lower()), None)
        if match is not None:
            return match
        if not metadata.is_chassis_full:
            return tree
        return {}

    # --- Handlers Sintéticos (Registrados vía JSON) ---

    def _build_status_payload(
        self,
        raw_text: str,
        tree: Dict[str, Any],
        metadata: BackupMetadata,
        **_: Any,
    ) -> Dict[str, Any]:
        return {
            "http_method": "GET",
            "status": "success",
            "results": {
                "version": metadata.version,
                "model": metadata.model,
                "build": metadata.build,
                "hostname": self.inspect_hostname(raw_text, fallback_tree=tree) or metadata.model,
            },
        }

    def _build_wan_payload(
        self,
        tree: Dict[str, Any],
        scope_root: Dict[str, Any],
        active_vdom: str,
        is_global_request: bool,
        **_: Any,
    ) -> Dict[str, Any]:
        intf_section = (
            scope_root.get("system interface")
            or self._deep_find(scope_root, "system interface")
        )
        if intf_section is None and not is_global_request:
            intf_section = self._deep_find(tree.get(self.GLOBAL_SCOPE, tree), "system interface")

        all_interfaces: List[Dict[str, Any]] = []
        if isinstance(intf_section, dict):
            all_interfaces = intf_section.get("results", [])
        elif isinstance(intf_section, list):
            all_interfaces = intf_section

        if not is_global_request and isinstance(all_interfaces, list):
            all_interfaces = filter_partition_resources(
                all_interfaces, active_vdom, require_owner=False
            )

        routes_raw = self._deep_find(scope_root, "router static")
        routes = routes_raw.get("results", routes_raw) if isinstance(routes_raw, dict) else routes_raw
        sdwan = self._deep_find(scope_root, "system sdwan")
        legacy_sdwan = self._deep_find(scope_root, "system virtual-wan-link")
        if sdwan is not None and legacy_sdwan is not None:
            raise ConfigParsingError("Se encontraron secciones alternativas de system/sdwan.")
        if sdwan is None:
            sdwan = legacy_sdwan

        wan_extracted = filter_auditable_wan_interfaces(
            self._network_normalizer.select_wan_interfaces(
                all_interfaces if isinstance(all_interfaces, list) else [],
                routes if isinstance(routes, list) else None,
                sdwan if isinstance(sdwan, dict) else None,
                target_vdom=None if is_global_request else active_vdom,
            )
        )
        payload: Dict[str, Any] = {
            "http_method": "GET",
            "status": "success",
            "results": wan_extracted,
        }
        if not wan_extracted:
            payload["unavailable_reason"] = (
                "Salida WAN indeterminada: no hay interfaces vinculadas a rutas por "
                "defecto utilizables ni indicios WAN suficientes."
            )
        return payload

    # --- Extracción de Secciones ---

    def _locate_raw_section(
        self,
        tree: Dict[str, Any],
        scope_root: Dict[str, Any],
        norm_key: str,
        entity_cfg: Dict[str, Any],
        is_global_request: bool,
    ) -> Tuple[Optional[Any], bool]:
        cli_commands = entity_cfg.get("cli_commands", [])
        block_names = [cmd.replace(self.BLOCK_START, "").strip() for cmd in cli_commands]
        for extra in (norm_key.replace("/", " "), norm_key):
            if extra not in block_names:
                block_names.append(extra)

        for bname in block_names:
            raw_section = (
                scope_root.get(bname)
                or scope_root.get(bname.replace(" ", "."))
                or self._deep_find(scope_root, bname)
            )
            if raw_section is not None:
                return raw_section, False

        if not is_global_request and entity_cfg.get("shared_global"):
            global_node = tree.get(self.GLOBAL_SCOPE, tree)
            for bname in block_names:
                raw_section = self._deep_find(global_node, bname)
                if raw_section is not None:
                    return raw_section, True

        return None, False

    def _resolve_entity_payload(
        self,
        norm_key: str,
        raw_text: str,
        tree: Dict[str, Any],
        scope_root: Dict[str, Any],
        metadata: BackupMetadata,
        active_vdom: str,
        is_global_request: bool,
    ) -> Optional[Dict[str, Any]]:
        entity_cfg = self.sections_profile.get(norm_key, {})

        synthetic_key = entity_cfg.get("synthetic_handler")
        if synthetic_key and synthetic_key in self._synthetic_handlers:
            return self._synthetic_handlers[synthetic_key](
                raw_text=raw_text,
                tree=tree,
                scope_root=scope_root,
                metadata=metadata,
                active_vdom=active_vdom,
                is_global_request=is_global_request,
            )

        raw_section, _ = self._locate_raw_section(
            tree, scope_root, norm_key, entity_cfg, is_global_request
        )

        if raw_section is not None:
            extracted = (
                raw_section.get("results", raw_section)
                if isinstance(raw_section, dict)
                else raw_section
            )
            if not is_global_request:
                extracted = filter_partition_resources(
                    extracted, active_vdom, require_owner=False
                )

            return {
                "http_method": "GET",
                "status": "success",
                "results": extracted,
            }

        entity_type = entity_cfg.get("entity_type")
        if entity_type == "single_record" and entity_cfg.get("defaults"):
            return {"http_method": "GET", "status": "success", "results": {}}
        if entity_type == "collection":
            return {"http_method": "GET", "status": "success", "results": []}

        return None

    # --- Orquestación Principal ---

    def parse(
        self,
        raw_text: str,
        rules: Optional[Sequence[Union[HardeningRule, Dict[str, Any]]]] = None,
        target_vdom: str = FortiOSConfigTreeParser.DEFAULT_VDOM,
        precomputed_tree: Optional[Dict[str, Any]] = None,
        precomputed_metadata: Optional[BackupMetadata] = None,
    ) -> ParsedBackupResult:
        metadata = precomputed_metadata or self.inspect_metadata(raw_text)
        active_vdom = target_vdom or self.DEFAULT_VDOM
        is_global_request = active_vdom.lower() == self.GLOBAL_SCOPE

        entities_map = self._build_entities_map(rules, is_global_request)
        tree = (
            precomputed_tree
            if precomputed_tree is not None
            else self.parse_targeted_tree(
                raw_text,
                target_blocks=self._cli_blocks_for_entities(entities_map) if rules else None,
            )
        )
        scope_root = self._resolve_scope_root(tree, metadata, active_vdom, is_global_request)
        cmdb_dump: Dict[str, Any] = {}
        if not is_global_request and metadata.is_chassis_full and not scope_root:
            return ParsedBackupResult(metadata=metadata, cmdb_dump=cmdb_dump)

        for norm_key, (rule_scope, original_entity_key) in entities_map.items():
            if not RuleCompatibilityFilter.is_scope_compatible(rule_scope, is_global_request):
                continue

            payload = self._resolve_entity_payload(
                norm_key=norm_key,
                raw_text=raw_text,
                tree=tree,
                scope_root=scope_root,
                metadata=metadata,
                active_vdom=active_vdom,
                is_global_request=is_global_request,
            )
            if payload is not None:
                register_dump_variants(cmdb_dump, norm_key, payload)
                register_dump_variants(cmdb_dump, original_entity_key, payload)

        return ParsedBackupResult(metadata=metadata, cmdb_dump=cmdb_dump)

    def parse_all_vdoms(
        self,
        raw_text: str,
        rules: Optional[Sequence[Union[HardeningRule, Dict[str, Any]]]] = None,
    ) -> Dict[str, ParsedBackupResult]:
        metadata = self.inspect_metadata(raw_text)
        scopes = self.detect_evaluation_scopes(raw_text, metadata=metadata)
        target_cli_blocks = self.collect_target_cli_blocks(rules)
        precomputed_tree = self.parse_targeted_tree(raw_text, target_blocks=target_cli_blocks)

        return {
            scope_name: self.parse(
                raw_text=raw_text,
                rules=rules,
                target_vdom=scope_name,
                precomputed_tree=precomputed_tree,
                precomputed_metadata=metadata,
            )
            for scope_name, _ in scopes
        }