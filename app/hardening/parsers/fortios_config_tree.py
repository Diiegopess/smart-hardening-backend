"""FortiOS selective CLI syntax tree parsing."""

import logging
import re
import shlex
import time
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from app.hardening.exceptions import ConfigParsingError

logger = logging.getLogger("app.hardening.parsers.fortios_conf_parser")


class FortiOSConfigTreeParser:
    """Build CLI trees using the entity catalog for item identities."""

    BLOCK_START = "config "
    ITEM_START = "edit "
    SET_CMD = "set "
    BLOCK_END_TOKENS = frozenset({"end", "next"})
    ROOT_CONTAINERS = frozenset({"vdom", "global"})
    DEFAULT_VDOM = "root"
    GLOBAL_SCOPE = "global"

    def __init__(self, sections_profile: Dict[str, Any]) -> None:
        self.sections_profile = sections_profile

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
            lexer = shlex.shlex(raw_val, posix=True)
            lexer.whitespace_split = True
            lexer.commenters = ""
            tokens = list(lexer)
        except ValueError as exc:
            raise ConfigParsingError("Valor CLI inválido.") from exc

        if not tokens:
            return ""
        raw_tokens = re.findall(
            r"""(?:[^\s'"\\]|\\.|"(?:\\.|[^"\\])*"|'[^']*')+""",
            raw_val,
        )
        if len(raw_tokens) != len(tokens):
            raise ConfigParsingError("Valor CLI inválido.")
        values = [
            value if "'" in raw or '"' in raw else self._safe_cast(value)
            for raw, value in zip(raw_tokens, tokens)
        ]
        if len(tokens) == 1:
            return values[0]
        return values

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
        vdom_selector: bool = False,
        section_name: str = "",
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

            if vdom_selector and stripped == "config vdom":
                if results_list:
                    content_dict["results"] = results_list
                return i, content_dict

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
                    section_name=(
                        f"{section_name}/{raw_block}"
                        if section_name and section_name.lower() not in self.ROOT_CONTAINERS
                        else raw_block
                    ),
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
                raw_name = stripped.split(" ", 1)[1]
                item_id = self._tokenize_value(raw_name)
                if lines_counter is not None:
                    lines_counter[0] += 1

                i, item_content = self._parse_block(
                    lines,
                    i + 1,
                    target_blocks=target_blocks,
                    lines_counter=lines_counter,
                    section_name=section_name,
                )
                root_section, _, nested_section = section_name.partition("/")
                entity_cfg = next(
                    (cfg for cfg in self.sections_profile.values()
                     if f"config {root_section}" in cfg.get("cli_commands", [])),
                    {},
                )
                identity_field = (
                    entity_cfg.get("nested_id_aliases", {}).get(nested_section, "name")
                    if nested_section else entity_cfg.get("id_alias", "name")
                )
                if identity_field in item_content and item_content[identity_field] != item_id:
                    raise ConfigParsingError(
                        f"Identificador contradictorio en {section_name.replace(' ', '/')}: {identity_field}."
                    )
                item_content[identity_field] = item_id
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
                    vdom_selector=block_key == "vdom",
                    section_name=block_name,
                )
                if is_root_container and isinstance(tree.get(block_name), dict):
                    existing = tree[block_name]
                    old_entries = existing.get("results", [])
                    new_entries = block_content.get("results", [])
                    if isinstance(old_entries, list) and isinstance(new_entries, list):
                        by_name = {
                            entry.get("name"): entry
                            for entry in old_entries if isinstance(entry, dict)
                        }
                        for entry in new_entries:
                            if isinstance(entry, dict) and entry.get("name") in by_name:
                                by_name[entry["name"]].update(entry)
                            else:
                                old_entries.append(entry)
                        if old_entries:
                            existing["results"] = old_entries
                    existing.update({k: v for k, v in block_content.items() if k != "results"})
                else:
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

