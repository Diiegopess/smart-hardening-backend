import logging
import re
from typing import Any, Dict, List, Optional

from app.devices.models import InterfaceRole, InterfaceType
from app.infrastructure.integrations.fortinet.schemas import (
    NormalizedDeviceInterface,
    NormalizedWANInterface,
)

logger = logging.getLogger(__name__)


class FortinetNetworkNormalizer:
    """
    Normaliza la configuración de red y resuelve la interfaz de salida a Internet (WAN)
    de forma agnóstica al modelo físico o versión de FortiOS.
    """

    @staticmethod
    def _interface_records(interfaces_data: Any) -> List[Dict[str, Any]]:
        if isinstance(interfaces_data, dict):
            interfaces_data = interfaces_data.get("results", interfaces_data)
        if isinstance(interfaces_data, dict):
            interfaces_data = [interfaces_data]
        if not isinstance(interfaces_data, list):
            logger.warning("Invalid FortiOS interface payload: expected an object or list.")
            return []
        records = []
        for item in interfaces_data:
            if not isinstance(item, dict):
                logger.warning("Ignoring non-object entry in FortiOS interface payload.")
                continue
            records.append(item)
        return records

    @staticmethod
    def _interface_role(interface: Dict[str, Any]) -> InterfaceRole:
        role = str(interface.get("role") or "").strip().lower()
        if role in {"wan", "lan", "dmz"}:
            return InterfaceRole(role)
        name = str(interface.get("name") or "").strip().lower()
        match = re.match(r"^(wan|lan|dmz)(?:\d+)?(?:$|[-_])", name)
        return InterfaceRole(match.group(1)) if match else InterfaceRole.UNDEFINED

    def normalize_interfaces(self, interfaces_data: Any) -> List[NormalizedDeviceInterface]:
        """Normaliza inventario físico/switch/agregado, sin VLANs ni túneles."""
        normalized = []
        types = {
            "physical": InterfaceType.PHYSICAL,
            "hard-switch": InterfaceType.HARD_SWITCH,
            "hard_switch": InterfaceType.HARD_SWITCH,
            "aggregate": InterfaceType.AGGREGATE,
            "mgmt": InterfaceType.PHYSICAL,
        }
        for interface in self._interface_records(interfaces_data):
            raw_type = str(interface.get("type") or "").strip().lower()
            interface_type = types.get(raw_type)
            if interface_type is None:
                continue
            name = interface.get("name")
            if not isinstance(name, str) or not name.strip():
                logger.warning("Ignoring FortiOS interface without a valid name.")
                continue
            name = name.strip()
            normalized.append(
                NormalizedDeviceInterface(
                    name=name,
                    type=interface_type,
                    role=self._interface_role(interface),
                    is_management=(
                        raw_type == "mgmt"
                        or re.fullmatch(r"mgmt(?:\d+)?", name, re.IGNORECASE) is not None
                    ),
                    vdom=interface.get("vdom"),
                )
            )
        return normalized

    @staticmethod
    def extract_allowaccess_tokens(allowaccess_val: Any) -> List[str]:
        """Convierte cadenas separadas por espacio 'https ping ssh' o listas en tokens normalizados."""
        if not allowaccess_val:
            return []
        if isinstance(allowaccess_val, list):
            return [str(item).strip().lower() for item in allowaccess_val if item]
        if isinstance(allowaccess_val, str):
            return [token.strip().lower() for token in allowaccess_val.split() if token.strip()]
        return []

    @classmethod
    def filter_wan_interfaces(
        cls,
        interfaces_data: Any,
    ) -> List[Dict[str, Any]]:
        """Selecciona WANs por rol o nombre, nunca por familia o número de puerto."""
        interfaces = cls._interface_records(interfaces_data)
        active_interfaces = [
            iface for iface in interfaces if str(iface.get("status", "up")).lower() != "down"
        ]
        explicit_wan = [
            iface
            for iface in active_interfaces
            if str(iface.get("role", "")).lower() == "wan"
        ]
        if explicit_wan:
            return explicit_wan

        return [
            iface
            for iface in active_interfaces
            if (
                cls._interface_role(iface) is InterfaceRole.WAN
                or (
                    str(iface.get("role") or "").strip().lower() not in {"lan", "dmz"}
                    and any(
                        hint in str(iface.get("alias") or "").lower()
                        for hint in ("wan", "internet")
                    )
                )
            )
        ]

    @staticmethod
    def _enabled(value: Any) -> bool:
        return str(value).strip().lower() not in {"down", "disable", "disabled", "false", "0"}

    @staticmethod
    def _default_route(route: Dict[str, Any]) -> bool:
        # CMDB static routes omit dst when its default (0.0.0.0/0) is unchanged.
        dst = route.get("dst", route.get("destination", "0.0.0.0/0"))
        if isinstance(dst, list):
            dst = " ".join(str(part) for part in dst)
        return " ".join(str(dst).lower().split()) in {"0.0.0.0/0", "0.0.0.0 0.0.0.0", "default"}

    @staticmethod
    def _route_metric(route: Dict[str, Any], key: str, default: int) -> int:
        value = route.get(key, default)
        try:
            metric = int(value)
        except (TypeError, ValueError) as exc:
            logger.error("Invalid FortiOS route %s: %r", key, value)
            raise ValueError(f"Invalid FortiOS route {key}: {value!r}") from exc
        if metric < 0:
            logger.error("Negative FortiOS route %s: %r", key, value)
            raise ValueError(f"Invalid FortiOS route {key}: {value!r}")
        return metric

    @staticmethod
    def _routing_records(routing_data: Any) -> List[Dict[str, Any]]:
        if isinstance(routing_data, dict) and "results" in routing_data:
            if routing_data.get("status", "success") != "success":
                logger.error("Unsuccessful FortiOS routing payload.")
                raise ValueError("Unsuccessful FortiOS routing payload.")
            routing_data = routing_data["results"]
        if isinstance(routing_data, dict):
            routing_data = [routing_data]
        if not isinstance(routing_data, list) or any(not isinstance(route, dict) for route in routing_data):
            logger.error("Invalid FortiOS routing payload.")
            raise ValueError("Invalid FortiOS routing payload.")
        return routing_data

    @staticmethod
    def _uses_sdwan(route: Dict[str, Any]) -> bool:
        return bool(
            route.get("sdwan-zone")
            or (route.get("device") or route.get("interface") or route.get("dev")) == "virtual-wan-link"
            or route.get("sdwan") == "enable"
            or route.get("virtual-wan-link") == "enable"
        )

    @classmethod
    def requires_sdwan(cls, routing_data: Any) -> bool:
        return any(
            cls._default_route(route) and cls._uses_sdwan(route)
            and cls._enabled(route.get("status", "enable"))
            for route in cls._routing_records(routing_data)
        )

    def select_wan_interfaces(
        self,
        interfaces_data: Any,
        routing_data: Any = None,
        sdwan_data: Any = None,
        *,
        target_vdom: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Candidatas configuradas, no conectividad operativa; conserva los campos CLI/CMDB."""
        def in_scope(record: Dict[str, Any]) -> bool:
            return not target_vdom or not record.get("vdom") or record["vdom"] == target_vdom

        interfaces = [
            record for record in self._interface_records(interfaces_data)
            if in_scope(record) and self._enabled(record.get("status", "up"))
            and isinstance(record.get("name"), str) and record["name"].strip()
        ]
        routes = [] if routing_data is None else self._routing_records(routing_data)
        defaults = [route for route in routes if in_scope(route) and self._default_route(route)]
        if not defaults:
            selected = []
            for interface in self.filter_wan_interfaces(interfaces):
                explicit = str(interface.get("role", "")).strip().lower() == "wan"
                selected.append({
                    **interface,
                    "detection_method": "explicit_role" if explicit else "name_heuristic",
                    "confidence": "medium" if explicit else "low",
                    "is_preferred": False,
                })
            if not selected:
                logger.warning("WAN egress undetermined in VDOM %s: no default route or WAN hints.", target_vdom)
            return selected

        sdwan_records = [] if sdwan_data is None else self._interface_records(sdwan_data)
        members = [
            member
            for config in sdwan_records if in_scope(config) and self._enabled(config.get("status", "enable"))
            for member in self._interface_records(config.get("members", []))
            if in_scope(member) and self._enabled(member.get("status", "enable"))
        ]
        selected_by_key: Dict[tuple[Optional[str], str], Dict[str, Any]] = {}
        for route in defaults:
            if not self._enabled(route.get("status", "enable")) or str(route.get("blackhole", "")).lower() == "enable":
                continue
            distance = self._route_metric(route, "distance", 10)
            priority = self._route_metric(route, "priority", 0)
            device = route.get("device") or route.get("interface") or route.get("dev")
            zones = route.get("sdwan-zone", [])
            if isinstance(zones, str):
                zones = [zones]
            use_sdwan = self._uses_sdwan(route)
            names = [
                member.get("interface") for member in members
                if not zones or member.get("zone", "virtual-wan-link") in zones
            ] if use_sdwan else [device]
            matched_route = False
            for interface in interfaces:
                if interface["name"] not in names:
                    continue
                owner = route.get("vdom")
                if owner and interface.get("vdom") and owner != interface["vdom"]:
                    continue
                matched_route = True
                key = (interface.get("vdom"), interface["name"])
                previous = selected_by_key.get(key)
                if previous and (previous["distance"], previous["priority"]) <= (distance, priority):
                    continue
                selected_by_key[key] = {
                    **interface,
                    "detection_method": "sdwan_default_route" if use_sdwan else "default_route",
                    "confidence": "high",
                    "distance": distance,
                    "priority": priority,
                    "is_preferred": False,
                }
            if not matched_route:
                logger.warning("Default route has no usable egress interface in VDOM %s: %r", target_vdom, route)

        selected = sorted(selected_by_key.values(), key=lambda item: (item["distance"], item["priority"]))
        best_by_vdom: Dict[Optional[str], tuple[int, int]] = {}
        for interface in selected:
            rank = (interface["distance"], interface["priority"])
            best = best_by_vdom.setdefault(interface.get("vdom"), rank)
            interface["is_preferred"] = rank == best
        if not selected:
            logger.warning("WAN egress undetermined in VDOM %s: default routes could not be resolved.", target_vdom)
        return selected

    def resolve_wan_interfaces(
        self,
        interfaces_data: Any,
        routing_data: Any = None,
        sdwan_data: Any = None,
        *,
        target_vdom: Optional[str] = None,
    ) -> List[NormalizedWANInterface]:
        normalized = []
        for interface in self.select_wan_interfaces(
            interfaces_data, routing_data, sdwan_data, target_vdom=target_vdom
        ):
            ip = interface.get("ip")
            normalized.append(NormalizedWANInterface.model_validate({
                **interface,
                "ip": " ".join(str(part) for part in ip) if isinstance(ip, list) else ip,
                "role": interface.get("role") or "undefined",
                "allowaccess": self.extract_allowaccess_tokens(interface.get("allowaccess")),
            }))
        return normalized

    def resolve_wan_interface(
        self,
        interfaces_data: Dict[str, Any],
        routing_data: Optional[Dict[str, Any]] = None,
    ) -> Optional[NormalizedWANInterface]:
        """Compatibilidad para consumidores que requieren una sola candidata."""
        candidates = self.resolve_wan_interfaces(interfaces_data, routing_data)
        return candidates[0] if candidates else None