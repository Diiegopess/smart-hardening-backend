# app/hardening/parsers/conf_parser.py
"""Parser universal de FortiOS basado en árbol con extracción cruda bajo demanda."""

from dataclasses import dataclass, field
import json
import logging
from pathlib import Path
import shlex
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

from app.hardening.engine._helpers import (
    extract_rule_target,
    normalize_entity_key,
    read_rule_attr,
    register_dump_variants,
)
from app.hardening.engine.compatibility import RuleCompatibilityFilter
from app.hardening.engine.partition import filter_partition_resources
from app.hardening.models import HardeningRule, RuleScope
from app.hardening.parsers.topology import BackupMetadata, TopologyInspector
from app.infrastructure.integrations.fortinet.normalizers.network_normalizer import (
    FortinetNetworkNormalizer,
)
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider
from app.infrastructure.integrations.fortinet.schemas import (
    BackupCliSectionsProfile,
    CliSectionConfig,
)

logger = logging.getLogger(__name__)


@dataclass
class ParsedBackupResult:
    metadata: BackupMetadata
    cmdb_dump: Dict[str, Any] = field(default_factory=dict)


class FortiOSConfParser:
    """
    Parser agnóstico de sintaxis CLI FortiOS estructurado en árbol en memoria.
    Extrae bloques crudos bajo demanda guiado exclusivamente por el perfil de entidades.
    """

    BLOCK_START = "config "
    ITEM_START = "edit "
    SET_CMD = "set "
    BLOCK_END_TOKENS = frozenset({"end", "next"})
    ROOT_CONTAINERS = frozenset({"vdom", "global"})
    DEFAULT_VDOM = "root"
    GLOBAL_SCOPE = "global"

    def __init__(
        self,
        cli_sections_path: Optional[Path] = None,
        syntax_provider: Optional[FortinetSyntaxProvider] = None,
        network_normalizer: Optional[FortinetNetworkNormalizer] = None,
        topology_inspector: Optional[TopologyInspector] = None,
        sections_profile: Optional[Dict[str, Any]] = None,
        **kwargs,
    ) -> None:
        self._profile = BackupCliSectionsProfile()
        self.sections_profile: Dict[str, Any] = {}

        if sections_profile is not None:
            self._profile = self._load_profile_definition({"entities": sections_profile})
            self.sections_profile = {
                normalize_entity_key(k): v
                for k, v in sections_profile.items()
                if isinstance(v, dict)
            }
        else:
            profile_path = cli_sections_path or (
                Path(__file__).resolve().parents[2]
                / "infrastructure"
                / "integrations"
                / "fortinet"
                / "profiles"
                / "fortigate_entity_sections.json"
            )
            if profile_path.exists():
                try:
                    with profile_path.open("r", encoding="utf-8") as f:
                        raw_data = json.load(f)
                        self._profile = self._load_profile_definition(raw_data)
                        raw_entities = raw_data.get("entities", {})
                        self.sections_profile = {
                            normalize_entity_key(k): v
                            for k, v in raw_entities.items()
                            if isinstance(v, dict)
                        }
                except Exception as e:
                    logger.warning("[CONF PARSER] No se pudo cargar perfil %s: %s", profile_path, e)

        self._syntax_provider = syntax_provider or FortinetSyntaxProvider()
        self._network_normalizer = network_normalizer or FortinetNetworkNormalizer()
        self.topology = topology_inspector or TopologyInspector()

        self._synthetic_handlers: Dict[str, Callable[..., Dict[str, Any]]] = {
            "system_status": self._build_status_payload,
            "wan_interface": self._build_wan_payload,
        }

    def _load_profile_definition(self, raw_data: Dict[str, Any]) -> BackupCliSectionsProfile:
        entities_raw = raw_data.get("entities", {})
        processed: Dict[str, CliSectionConfig] = {}
        for key, val in entities_raw.items():
            norm_key = normalize_entity_key(key)
            if isinstance(val, str):
                processed[norm_key] = CliSectionConfig(
                    cli_commands=[val], field_aliases={}, defaults=[]
                )
            elif isinstance(val, dict):
                processed[norm_key] = CliSectionConfig.model_validate(val)
        return BackupCliSectionsProfile(entities=processed)

    # --- Tokenización y Lectura Sintáctica del AST ---

    @staticmethod
    def _safe_cast(val: str) -> Union[int, str]:
        if val.isdigit() and (len(val) == 1 or not val.startswith("0")):
            return int(val)
        return val

    def _tokenize_value(self, raw_val: str) -> Any:
        raw_val = raw_val.strip()
        if not raw_val:
            return ""
        try:
            tokens = shlex.split(raw_val)
        except ValueError:
            tokens = raw_val.split()

        if not tokens:
            return ""
        if len(tokens) == 1:
            return self._safe_cast(tokens[0])
        return [self._safe_cast(t) for t in tokens]

    @classmethod
    def _skip_block(cls, lines: List[str], start_idx: int) -> int:
        depth = 1
        i = start_idx
        n = len(lines)
        while i < n and depth > 0:
            stripped = lines[i].strip()
            if stripped.startswith(cls.BLOCK_START):
                depth += 1
            elif stripped == "end":
                depth -= 1
            i += 1
        return i

    @staticmethod
    def _consume_multiline_quoted(
        lines: List[str], start_idx: int, initial_val: str
    ) -> Tuple[int, str]:
        """Consolida valores 'set' que abren comillas dobles en una línea y cierran en líneas posteriores."""
        buffer = [initial_val[1:]]
        i = start_idx + 1
        n = len(lines)
        while i < n:
            raw_line = lines[i]
            stripped = raw_line.rstrip()
            if stripped.endswith('"') and not stripped.endswith('\\"'):
                buffer.append(stripped[:-1])
                return i + 1, "\n".join(buffer)
            buffer.append(raw_line)
            i += 1
        return i, "\n".join(buffer)

    def _parse_block(
        self,
        lines: List[str],
        start_idx: int,
        target_blocks: Optional[Set[str]] = None,
        lines_counter: Optional[List[int]] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        content_dict: Dict[str, Any] = {}
        results_list: List[Dict[str, Any]] = []
        i = start_idx
        n = len(lines)

        while i < n:
            stripped = lines[i].strip()
            if not stripped or stripped.startswith("#"):
                i += 1
                if lines_counter is not None:
                    lines_counter[0] += 1
                continue

            if stripped in self.BLOCK_END_TOKENS:
                if lines_counter is not None:
                    lines_counter[0] += 1
                if results_list:
                    content_dict["results"] = results_list
                return i + 1, content_dict

            if stripped.startswith(self.BLOCK_START):
                raw_block = stripped.split(" ", 1)[1].strip("\"'")
                sub_block = raw_block.lower()
                is_container = sub_block in self.ROOT_CONTAINERS

                if target_blocks and not is_container and sub_block not in target_blocks:
                    i = self._skip_block(lines, i + 1)
                    continue

                if lines_counter is not None:
                    lines_counter[0] += 1

                child_targets = target_blocks if is_container else None
                i, sub_content = self._parse_block(
                    lines,
                    i + 1,
                    target_blocks=child_targets,
                    lines_counter=lines_counter,
                )

                actual_content = (
                    sub_content["results"]
                    if isinstance(sub_content, dict) and list(sub_content.keys()) == ["results"]
                    else sub_content
                )

                if results_list and isinstance(results_list[-1], dict):
                    results_list[-1][raw_block] = actual_content
                else:
                    content_dict[raw_block] = actual_content
                continue

            if stripped.startswith(self.ITEM_START):
                raw_name = stripped.split(" ", 1)[1].strip("\"'")
                if lines_counter is not None:
                    lines_counter[0] += 1

                i, item_content = self._parse_block(
                    lines,
                    i + 1,
                    target_blocks=target_blocks,
                    lines_counter=lines_counter,
                )
                item_content["name"] = self._safe_cast(raw_name)
                results_list.append(item_content)
                continue

            if stripped.startswith(self.SET_CMD):
                if lines_counter is not None:
                    lines_counter[0] += 1
                parts = stripped.split(" ", 2)
                if len(parts) >= 2:
                    key = parts[1].strip()
                    val = parts[2].strip() if len(parts) > 2 else ""

                    if val.startswith('"') and (
                        len(val) == 1 or not val.endswith('"') or val.endswith('\\"')
                    ):
                        next_i, parsed_val = self._consume_multiline_quoted(lines, i, val)
                        if lines_counter is not None:
                            lines_counter[0] += max(0, next_i - i - 1)
                        i = next_i
                    else:
                        parsed_val = self._tokenize_value(val) if val else True
                        i += 1

                    if results_list and isinstance(results_list[-1], dict):
                        results_list[-1][key] = parsed_val
                    else:
                        content_dict[key] = parsed_val
                else:
                    i += 1
                continue

            if lines_counter is not None:
                lines_counter[0] += 1
            i += 1

        if results_list:
            content_dict["results"] = results_list
        return i, content_dict

    def parse_full_tree(self, raw_text: str) -> Dict[str, Any]:
        return self.parse_targeted_tree(raw_text, target_blocks=None)

    def parse_targeted_tree(
        self, raw_text: str, target_blocks: Optional[Set[str]] = None
    ) -> Dict[str, Any]:
        t_start = time.perf_counter()
        lines = [line.rstrip("\r\n") for line in raw_text.splitlines()]
        n = len(lines)

        tree: Dict[str, Any] = {}
        i = 0
        lines_counter = [0]
        clean_target_blocks = {b.lower() for b in target_blocks} if target_blocks else None

        while i < n:
            stripped = lines[i].strip()
            if stripped.startswith(self.BLOCK_START):
                block_name = stripped.split(" ", 1)[1].strip("\"'")
                block_key = block_name.lower()
                is_root_container = block_key in self.ROOT_CONTAINERS

                if clean_target_blocks and not is_root_container and block_key not in clean_target_blocks:
                    i = self._skip_block(lines, i + 1)
                    continue

                lines_counter[0] += 1
                child_targets = clean_target_blocks if is_root_container else None
                i, block_content = self._parse_block(
                    lines,
                    i + 1,
                    target_blocks=child_targets,
                    lines_counter=lines_counter,
                )
                tree[block_name] = block_content
            else:
                lines_counter[0] += 1
                i += 1

        elapsed_ms = (time.perf_counter() - t_start) * 1000
        real_parsed = lines_counter[0]
        if n > 0:
            pct = ((n - real_parsed) / n) * 100
            logger.info(
                "[AST OPTIMIZADO POR DEMANDA] Líneas totales: %d | "
                "Líneas procesadas en AST: %d (%.2f%% omitidas) | Tiempo: %.2f ms",
                n,
                real_parsed,
                pct,
                elapsed_ms,
            )
        return tree

    # --- Delegación de Topología ---

    def has_config_header(self, raw_text: str) -> bool:
        return self.topology.has_config_header(raw_text)

    def inspect_metadata(self, raw_text: str) -> BackupMetadata:
        return self.topology.inspect_metadata(raw_text)

    def inspect_vdom_names(self, raw_text: str) -> List[str]:
        return self.topology.inspect_vdom_names(raw_text)

    def detect_evaluation_scopes(self, raw_text: str) -> List[Tuple[str, bool]]:
        return self.topology.detect_evaluation_scopes(raw_text)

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
        results = raw_intfs.get("results", []) if isinstance(raw_intfs, dict) else []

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

    def _collect_nested_endpoints(self, node: Any, entities: Set[str]) -> None:
        if isinstance(node, dict):
            ep = node.get("target_endpoint") or node.get("target_entity")
            if isinstance(ep, str) and ep.strip():
                entities.add(normalize_entity_key(ep))
            for v in node.values():
                self._collect_nested_endpoints(v, entities)
        elif isinstance(node, list):
            for item in node:
                self._collect_nested_endpoints(item, entities)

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
                rule_targets: List[str] = []
                primary_entity = extract_rule_target(rule)
                if primary_entity:
                    rule_targets.append(primary_entity)

                nested_set: Set[str] = set()
                spec = read_rule_attr(rule, "rule_spec") or read_rule_attr(rule, "condition") or {}
                self._collect_nested_endpoints(spec, nested_set)
                for ne in sorted(nested_set):
                    if ne not in rule_targets:
                        rule_targets.append(ne)

                for entity in rule_targets:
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

        target_cli_blocks: Set[str] = set(self.ROOT_CONTAINERS)
        for rule in rules:
            rule_entities: Set[str] = set()
            entity = extract_rule_target(rule)
            if entity:
                rule_entities.add(normalize_entity_key(entity))

            spec = read_rule_attr(rule, "rule_spec") or read_rule_attr(rule, "condition") or {}
            self._collect_nested_endpoints(spec, rule_entities)

            for norm_key in rule_entities:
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
        if match and len(match.keys()) > 1:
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

        routes_raw = self._deep_find(scope_root, "router static") or self._deep_find(tree, "router static")
        routes = routes_raw.get("results", routes_raw) if isinstance(routes_raw, dict) else routes_raw
        sdwan = self._deep_find(scope_root, "system sdwan") or self._deep_find(tree, "system sdwan")

        wan_extracted = self._network_normalizer.select_wan_interfaces(
            all_interfaces if isinstance(all_interfaces, list) else [],
            routes if isinstance(routes, list) else None,
            sdwan if isinstance(sdwan, dict) else None,
            target_vdom=None if is_global_request else active_vdom,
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

        if not is_global_request:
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
        target_vdom: str = DEFAULT_VDOM,
        precomputed_tree: Optional[Dict[str, Any]] = None,
        precomputed_metadata: Optional[BackupMetadata] = None,
    ) -> ParsedBackupResult:
        metadata = precomputed_metadata or self.inspect_metadata(raw_text)
        active_vdom = target_vdom or self.DEFAULT_VDOM
        is_global_request = active_vdom.lower() == self.GLOBAL_SCOPE

        entities_map = self._build_entities_map(rules, is_global_request)
        target_cli_blocks = self.collect_target_cli_blocks(rules)
        tree = (
            precomputed_tree
            if precomputed_tree is not None
            else self.parse_targeted_tree(raw_text, target_blocks=target_cli_blocks)
        )
        scope_root = self._resolve_scope_root(tree, metadata, active_vdom, is_global_request)
        cmdb_dump: Dict[str, Any] = {}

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
        scopes = self.detect_evaluation_scopes(raw_text)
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