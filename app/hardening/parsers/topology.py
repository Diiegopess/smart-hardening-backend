# app/hardening/parsers/topology.py
"""Inspección de metadatos, VDOMs, serial y ámbitos sobre configuraciones de FortiOS."""

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple

from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider


@dataclass
class BackupMetadata:
    model: str = "FortiGate"
    version: str = "7.2.x"
    build: Optional[str] = None
    vdom_enabled: bool = False
    is_global_dump: bool = False
    vd_name: Optional[str] = None
    is_chassis_full: bool = False
    has_header: bool = False


class TopologyInspector:
    """Inspecciona encabezados, VDOMs y ámbitos válidos sin parsear todo el AST."""

    @staticmethod
    def has_config_header(raw_text: str) -> bool:
        if not raw_text:
            return False
        signatures = (
            "#config-version=",
            "#conf_file_ver=",
            "#buildno=",
            "#global_vdom=",
            "config system global",
            "config vdom",
        )
        sample = raw_text[:4096]
        return any(sig in sample for sig in signatures)

    def inspect_metadata(self, raw_text: str) -> BackupMetadata:
        meta = BackupMetadata()
        has_vdom = False
        has_global = False

        for idx, line in enumerate(raw_text.splitlines()):
            if idx < 50:
                if line.startswith("#config-version="):
                    meta.has_header = True
                    match = re.search(r"#config-version=([A-Za-z0-9_-]+)-(\d+\.\d+\.\d+)", line)
                    if match:
                        meta.model = match.group(1)
                        meta.version = match.group(2)
                    b_match = re.search(r"build(\d+)", line)
                    if b_match:
                        meta.build = b_match.group(1)
                    meta.vdom_enabled = "vdom=1" in line
                elif line.startswith("#global_vdom="):
                    meta.has_header = True
                    meta.is_global_dump = "#global_vdom=1" in line
                    vd_match = re.search(r"vd_name=([^/\r\n:\s]+)", line)
                    if vd_match:
                        meta.vd_name = vd_match.group(1).strip()

            stripped = line.strip()
            if stripped == "config vdom":
                has_vdom = True
            elif stripped == "config global":
                has_global = True

        meta.is_chassis_full = has_vdom and has_global

        if meta.is_chassis_full:
            meta.vdom_enabled = True
            meta.is_global_dump = False
        elif meta.vd_name:
            meta.is_global_dump = False
        elif has_global and not has_vdom:
            meta.is_global_dump = True
        elif not meta.vdom_enabled and not has_global:
            meta.is_global_dump = False

        return meta

    def inspect_vdom_names(
        self, raw_text: str, metadata: Optional[BackupMetadata] = None
    ) -> List[str]:
        meta = metadata if metadata is not None else self.inspect_metadata(raw_text)
        if meta.vd_name and not meta.is_chassis_full:
            return [meta.vd_name]

        vdoms: List[str] = []
        in_root_vdom_block = False
        depth = 0
        in_multiline_quote = False

        for line in raw_text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            if in_multiline_quote:
                if line.rstrip().endswith('"') and not line.rstrip().endswith('\\"'):
                    in_multiline_quote = False
                continue

            if stripped.startswith("set "):
                parts = stripped.split(" ", 2)
                val = parts[2].strip() if len(parts) > 2 else ""
                if val.startswith('"') and (len(val) == 1 or not val.endswith('"') or val.endswith('\\"')):
                    in_multiline_quote = True
                continue

            if not in_root_vdom_block:
                if stripped == "config vdom" and depth == 0:
                    in_root_vdom_block = True
                    depth = 1
                elif stripped.startswith("config "):
                    depth += 1
                elif stripped == "end" and depth > 0:
                    depth -= 1
                continue

            if depth == 1 and stripped.startswith("edit "):
                name = stripped.split(" ", 1)[1].strip('\"')
                if name and name not in vdoms:
                    vdoms.append(name)
            elif stripped.startswith("config "):
                depth += 1
            elif stripped == "end":
                depth -= 1
                if depth == 0:
                    break

        return vdoms if vdoms else ["root"]

    def detect_evaluation_scopes(
        self, raw_text: str, metadata: Optional[BackupMetadata] = None
    ) -> List[Tuple[str, bool]]:
        meta = metadata if metadata is not None else self.inspect_metadata(raw_text)

        if meta.is_chassis_full:
            vdom_list = self.inspect_vdom_names(raw_text, metadata=meta)
            scopes: List[Tuple[str, bool]] = [("global", True)]
            for vdom in vdom_list:
                if vdom.lower() != "global":
                    scopes.append((vdom, False))
            return scopes

        if meta.vd_name:
            return [(meta.vd_name, False)]

        if meta.vdom_enabled and meta.is_global_dump:
            return [("global", True)]

        return [("global", True), ("root", False)]

    @staticmethod
    def inspect_hostname(raw_text: str, fallback_tree: Optional[Dict[str, Any]] = None) -> Optional[str]:
        if fallback_tree:
            h = (
                fallback_tree.get("global", {}).get("system global", {}).get("hostname")
                or fallback_tree.get("system global", {}).get("hostname")
            )
            if h:
                return str(h)

        match = re.search(r"^\s*set\s+hostname\s+[\"']?([^\"']+)[\"']?", raw_text, re.MULTILINE)
        if match:
            return match.group(1).strip()
        return "FortiGate"

    @staticmethod
    def inspect_serial_number(raw_text: str, filename: Optional[str] = None) -> Optional[str]:
        normalize = FortinetSyntaxProvider.normalize_serial_number
        for line in raw_text.splitlines()[:50]:
            clean_line = line.strip()
            if not clean_line.startswith("#"):
                continue
            for token in re.split(r"[\s=:,;/\-]+", clean_line.lstrip("#")):
                serial = normalize(token)
                if serial:
                    return serial

        match = re.search(
            r"^\s*set\s+(?:alias|hostname)\s+[\"']?([A-Z0-9]{16})[\"']?",
            raw_text,
            re.MULTILINE,
        )
        if match:
            return match.group(1).upper()

        if filename:
            for token in re.split(r"[^A-Za-z0-9]+", Path(filename).stem):
                serial = normalize(token)
                if serial:
                    return serial
        return None