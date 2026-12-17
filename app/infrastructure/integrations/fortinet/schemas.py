# app/infrastructure/integrations/fortinet/schemas.py

import re
from typing import Any, Dict, List, Literal, Optional, Tuple
from pydantic import BaseModel, Field
from app.infrastructure.integrations.schemas import BaseConnectivityResult
from app.devices.models import InterfaceRole, InterfaceType, PlatformType


class FortiGateConnectivityResult(BaseConnectivityResult):
    """Resultado técnico del sondeo L7 contra la REST API de FortiOS."""

    detected_device_type: Optional[str] = Field(
        None, description="Tipo o modelo detectado por el endpoint FortiOS"
    )
    serial_number: Optional[str] = Field(None, description="Número de serie extraído del chasis/VM FortiGate")
    detected_version: Optional[str] = Field(None, description="Versión principal o build de FortiOS detectado")
    vdom_mode: Optional[str] = Field(None, description="Modo de VDOM configurado en el equipo")
    hardware_model: Optional[str] = None
    platform_type: Optional[PlatformType] = None
    os_version: Optional[str] = None
    has_disk: Optional[bool] = None
    max_vdoms: Optional[int] = None
    api_capabilities: Optional[dict[str, Any]] = None


class NormalizedDeviceInterface(BaseModel):
    """Interfaz de inventario normalizada desde system/interface."""

    name: str
    type: InterfaceType
    role: InterfaceRole = InterfaceRole.UNDEFINED
    is_management: bool = False
    vdom: Optional[str] = None


class NormalizedWANInterface(BaseModel):
    """Representación canónica de una interfaz WAN para reglas de hardening."""
    name: str = Field(..., description="Nombre físico o lógico de la interfaz (ej. wan1, port1)")
    ip: Optional[str] = Field(None, description="Dirección IP configurada con máscara")
    role: str = Field("wan", description="Rol asignado en FortiOS")
    status: str = Field("up", description="Estado operativo de la interfaz (up/down)")
    allowaccess: List[str] = Field(default_factory=list, description="Servicios de gestión permitidos (https, ping, ssh, etc.)")
    vdom: Optional[str] = None
    detection_method: Literal["explicit_role", "default_route", "sdwan_default_route", "name_heuristic"]
    confidence: Literal["high", "medium", "low"] = "low"
    distance: Optional[int] = None
    priority: Optional[int] = None
    is_preferred: bool = False


# =============================================================================
# ESQUEMAS DECLARATIVOS PARA SECCIONES CLI, ALIASES Y DEFAULTS (BACKUP OFFLINE)
# =============================================================================

def parse_semver_tuple(version_str: str) -> Tuple[int, ...]:
    """Convierte cadenas como '7.2.4', 'v7.0.12' o '7.2.x' a tupla de enteros comparables."""
    clean = re.sub(r"[^\d.]", "", version_str.strip())
    parts = []
    for p in clean.split("."):
        if p.isdigit():
            parts.append(int(p))
        else:
            break
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def version_matches_constraint(version: str, constraint: str) -> bool:
    """
    Verifica si una versión de FortiOS cumple con una restricción semántica.
    Soporta '*', comodines, y operadores individuales o compuestos (ej. '>=7.0.0,<7.2.0').
    """
    if not constraint or constraint.strip() == "*":
        return True

    try:
        target_tuple = parse_semver_tuple(version)
    except Exception:
        return False

    sub_constraints = [c.strip() for c in constraint.split(",") if c.strip()]
    for sub in sub_constraints:
        match = re.match(r"^(>=|<=|>|<|==|=|!=)?\s*([vV]?\d+(?:\.\d+)*.*)$", sub)
        if not match:
            continue
        op, ver_spec = match.groups()
        op = op or "=="
        spec_tuple = parse_semver_tuple(ver_spec)

        if op in ("==", "=") and not (target_tuple == spec_tuple):
            return False
        elif op == "!=" and not (target_tuple != spec_tuple):
            return False
        elif op == ">=" and not (target_tuple >= spec_tuple):
            return False
        elif op == "<=" and not (target_tuple <= spec_tuple):
            return False
        elif op == ">" and not (target_tuple > spec_tuple):
            return False
        elif op == "<" and not (target_tuple < spec_tuple):
            return False

    return True


class DefaultValueRule(BaseModel):
    """Regla condicional de valores predeterminados según versión de FortiOS."""

    version_constraint: str = Field(
        ...,
        description="Restricción semántica de versión (ej. '>=7.2.0', '<7.2.0', '*')"
    )
    values: Dict[str, Any] = Field(
        default_factory=dict,
        description="Diccionario de campos canónicos y sus valores por defecto si están omitidos en CLI"
    )

    def matches(self, firmware_version: str) -> bool:
        return version_matches_constraint(firmware_version, self.version_constraint)


# app/infrastructure/integrations/fortinet/schemas.py

class CliSectionConfig(BaseModel):
    """Configuración declarativa para la extracción y normalización de una entidad CLI."""

    cli_commands: List[str] = Field(
        default_factory=list,
        description="Lista priorizada de comandos de bloque CLI equivalentes para esta entidad"
    )
    depends_on_cli: List[str] = Field(default_factory=list)
    synthetic_handler: Optional[str] = None
    shared_global: bool = False
    entity_type: Literal["single_record", "collection"] = Field(
        default="collection",
        description="Naturaleza de la entidad: registro plano (dict) o tabla/lista (collection)"
    )
    id_alias: str = "name"
    nested_id_aliases: Dict[str, str] = Field(default_factory=dict)
    field_aliases: Dict[str, List[str]] = Field(
        default_factory=dict,
        description="Mapeo: nombre canónico estándar -> lista de aliases CLI posibles"
    )
    defaults: List[DefaultValueRule] = Field(
        default_factory=list,
        description="Reglas de inyección de valores por defecto ordenadas por versión"
    )

    def get_reverse_alias_map(self) -> Dict[str, str]:
        """
        Genera un índice inverso O(1): alias_cli -> nombre_canonico.
        Garantiza que el nombre canónico también apunte a sí mismo.
        """
        reverse_map: Dict[str, str] = {}
        for canonical, aliases in self.field_aliases.items():
            reverse_map[canonical] = canonical
            for alias in aliases:
                reverse_map[alias] = canonical
        return reverse_map

    def resolve_defaults_for_version(self, firmware_version: str) -> Dict[str, Any]:
        """Calcula los defaults acumulados para la versión solicitada (última regla aplicable sobreescribe)."""
        resolved: Dict[str, Any] = {}
        for rule in self.defaults:
            if rule.matches(firmware_version):
                resolved.update(rule.values)
        return resolved


class BackupCliSectionsProfile(BaseModel):
    """Catálogo raíz que define la variabilidad declarativa de todas las entidades de backup."""

    entities: Dict[str, CliSectionConfig] = Field(
        default_factory=dict,
        description="Diccionario indexado por la ruta de entidad lógica canónica (ej. 'system/global')"
    )