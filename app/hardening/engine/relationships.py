"""Operadores relacionales declarativos, independientes del fabricante."""

from ipaddress import ip_address, ip_network
from typing import Any, Callable, Dict, List, Literal, Optional, Set, Tuple, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.hardening.engine.operators import get_nested_value, normalize_port_ranges
from app.hardening.evidence import protect_evidence_value
from app.hardening.models import CheckResult


class _Config(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class EntityRef(_Config):
    entity: str = Field(alias="__entity__", min_length=1)
    key: str = Field(min_length=1)


class GroupRef(EntityRef):
    members: List[str] = Field(min_length=1)
    children: Optional[str] = None
    where: Dict[str, Any] = Field(default_factory=dict)
    parent_where: Dict[str, Any] = Field(default_factory=dict)
    defaults: Dict[str, Any] = Field(default_factory=dict)
    key_default: Optional[str] = None

    @field_validator("members")
    @classmethod
    def valid_members(cls, values: List[str]) -> List[str]:
        if any(not value.strip() for value in values):
            raise ValueError("Los campos de miembros no pueden estar vacíos.")
        return values


class SourceRef(_Config):
    entity: str = Field(alias="__entity__", min_length=1)
    fields: List[str] = Field(min_length=1)

    @field_validator("fields")
    @classmethod
    def valid_fields(cls, values: List[str]) -> List[str]:
        if any(not value.strip() for value in values):
            raise ValueError("Los campos de referencia no pueden estar vacíos.")
        return values


class SignatureField(_Config):
    field: str = Field(min_length=1)
    normalize: Literal["casefold", "exact", "port_ranges"] = "casefold"
    default: Any = ""


class FieldsSignature(_Config):
    kind: Literal["fields"]
    fields: List[SignatureField] = Field(min_length=1)


class IPIntervalSignature(_Config):
    kind: Literal["ip_interval"]
    type_field: str = Field(min_length=1)
    network_types: List[str] = Field(min_length=1)
    range_types: List[str] = Field(min_length=1)
    network_field: str = Field(min_length=1)
    start_field: str = Field(min_length=1)
    end_field: str = Field(min_length=1)

    @model_validator(mode="after")
    def distinct_types(self) -> "IPIntervalSignature":
        if {value.casefold() for value in self.network_types} & {
            value.casefold() for value in self.range_types
        }:
            raise ValueError("Los tipos de red e intervalo no pueden coincidir.")
        return self


class UniqueConfig(_Config):
    source: EntityRef
    signature: Union[FieldsSignature, IPIntervalSignature] = Field(discriminator="kind")
    prerequisite: Optional[Dict[str, Any]] = None
    case_sensitive: bool = False


class ReferencedConfig(_Config):
    sources: List[SourceRef] = Field(min_length=1)
    groups: List[GroupRef] = Field(default_factory=list)
    item_key: str = Field(default="name", min_length=1)
    case_sensitive: bool = False
    allowed_literals: List[str] = Field(default_factory=list)


class ResolveConfig(_Config):
    target: EntityRef
    groups: List[GroupRef] = Field(default_factory=list)
    item_key: str = Field(default="name", min_length=1)
    allowed_literals: List[str] = Field(default_factory=list)
    forbidden: List[str] = Field(default_factory=list)
    check: Optional[Dict[str, Any]] = None
    case_sensitive: bool = False

    @model_validator(mode="after")
    def distinct_literals(self) -> "ResolveConfig":
        allowed = {_key(value, self.case_sensitive) for value in self.allowed_literals}
        forbidden = {_key(value, self.case_sensitive) for value in self.forbidden}
        if allowed & forbidden:
            raise ValueError("Un literal no puede estar permitido y prohibido.")
        return self


class SubsetConfig(_Config):
    target: EntityRef
    groups: List[GroupRef] = Field(default_factory=list)
    item_key: str = Field(default="name", min_length=1)
    case_sensitive: bool = False


RELATIONAL_OPERATORS = {
    "unique_by": UniqueConfig,
    "referenced_by": ReferencedConfig,
    "references_resolve": ResolveConfig,
    "references_subset": SubsetConfig,
}


def validate_relational_check(node: Dict[str, Any]) -> _Config:
    operator = node["operator"]
    if not isinstance(node.get("field"), str) or not node["field"].strip():
        raise ValueError(f"El operador '{operator}' requiere un campo.")
    if set(node) - {"operator", "field", "value"}:
        raise ValueError(f"Parámetros desconocidos para '{operator}'.")
    return RELATIONAL_OPERATORS[operator].model_validate(node.get("value"))


def _names(value: Any, item_key: str) -> List[str]:
    if value is None:
        return []
    items = value if isinstance(value, list) else [value]
    names = []
    for item in items:
        if isinstance(item, dict):
            if item_key not in item:
                raise ValueError(f"Referencia sin campo '{item_key}'.")
            item = item.get(item_key)
        if item is not None and str(item).strip():
            names.append(str(item).strip())
    return names


def _key(value: Any, case_sensitive: bool) -> str:
    text = str(value).strip()
    return text if case_sensitive else text.casefold()


class _NotComparable(ValueError):
    pass


class DuplicateEntityIdentityError(ValueError):
    """La identidad de una entidad relacional no identifica un único registro."""


def _signature(record: Dict[str, Any], config: Union[FieldsSignature, IPIntervalSignature]) -> Tuple[Any, ...]:
    if isinstance(config, FieldsSignature):
        result = []
        for component in config.fields:
            value = get_nested_value(record, component.field)
            if value is None:
                value = component.default
            if component.normalize == "port_ranges":
                result.append(normalize_port_ranges(value))
            else:
                values = value if isinstance(value, list) else [value]
                result.append(tuple(sorted(
                    str(item) if component.normalize == "exact" else str(item).casefold()
                    for item in values
                )))
        return tuple(result)
    kind_value = get_nested_value(record, config.type_field)
    if kind_value is None or not str(kind_value).strip():
        raise ValueError(f"tipo no configurado en '{config.type_field}'")
    kind = str(kind_value).casefold()
    if kind in {value.casefold() for value in config.network_types}:
        subnet = get_nested_value(record, config.network_field)
        if isinstance(subnet, list):
            subnet = " ".join(str(part) for part in subnet)
        parts = str(subnet or "").split()
        if len(parts) == 2:
            network = ip_network(f"{parts[0]}/{parts[1]}", strict=False)
        elif len(parts) == 1:
            network = ip_network(parts[0], strict=False)
        else:
            raise ValueError("subred ausente o inválida")
        return network.version, int(network.network_address), int(network.broadcast_address)
    if kind in {value.casefold() for value in config.range_types}:
        start = ip_address(str(get_nested_value(record, config.start_field)))
        end = ip_address(str(get_nested_value(record, config.end_field)))
        if start.version != end.version or int(start) > int(end):
            raise ValueError("intervalo IP inválido")
        return start.version, int(start), int(end)
    raise _NotComparable(f"tipo de dirección no comparable: {kind}")


CheckCallback = Callable[[Dict[str, Any], Dict[str, Any]], Tuple[bool, List[CheckResult]]]


class RelationshipChecks:
    def __init__(self, entities: Dict[str, List[Dict[str, Any]]], primary_entity: str) -> None:
        self.entities = entities
        self.primary_entity = primary_entity
        self._indexes: Dict[Tuple[str, str, bool], Dict[str, Dict[str, Any]]] = {}
        self._groups: Dict[str, Dict[str, List[str]]] = {}
        self._duplicates: Dict[str, Tuple[Dict[Tuple[Any, ...], List[str]], List[str]]] = {}
        self._references: Dict[str, Tuple[Set[str], List[str]]] = {}
        self._configs: Dict[int, _Config] = {}

    def _index(self, source: EntityRef, case_sensitive: bool) -> Dict[str, Dict[str, Any]]:
        cache_key = (source.entity, source.key, case_sensitive)
        if cache_key not in self._indexes:
            result = {}
            for record in self.entities.get(source.entity, []):
                key = get_nested_value(record, source.key)
                if key is None or not str(key).strip():
                    raise ValueError(f"Registro sin identidad '{source.key}' en '{source.entity}'.")
                normalized = _key(key, case_sensitive)
                if normalized in result:
                    raise DuplicateEntityIdentityError(
                        f"Identificador duplicado en '{source.entity}': '{key}'."
                    )
                result[normalized] = record
            self._indexes[cache_key] = result
        return self._indexes[cache_key]

    @staticmethod
    def _matches(
        record: Dict[str, Any], conditions: Dict[str, Any], defaults: Dict[str, Any], case_sensitive: bool
    ) -> bool:
        return all(
            _key(get_nested_value(record, field) if get_nested_value(record, field) is not None
                 else defaults.get(field), case_sensitive) == _key(value, case_sensitive)
            for field, value in conditions.items()
        )

    def _group_index(
        self, groups: List[GroupRef], item_key: str, case_sensitive: bool
    ) -> Dict[str, List[str]]:
        cache_key = repr((groups, item_key, case_sensitive))
        if cache_key not in self._groups:
            result: Dict[str, List[str]] = {}
            for group in groups:
                for parent in self.entities.get(group.entity, []):
                    if not self._matches(parent, group.parent_where, group.defaults, case_sensitive):
                        continue
                    children = get_nested_value(parent, group.children) if group.children else [parent]
                    if children is None:
                        continue
                    if not isinstance(children, list):
                        raise ValueError(f"Colección anidada inválida en '{group.entity}'.")
                    for child in children:
                        if not isinstance(child, dict):
                            raise ValueError(f"Elemento de grupo inválido en '{group.entity}'.")
                        if not self._matches(child, group.where, group.defaults, case_sensitive):
                            continue
                        key = get_nested_value(child, group.key)
                        if key is None:
                            key = group.key_default
                        group_names = _names(key, item_key)
                        if not group_names:
                            raise ValueError(f"Grupo sin identificador '{group.key}' en '{group.entity}'.")
                        for name in group_names:
                            result.setdefault(_key(name, case_sensitive), []).extend(
                                member for field in group.members
                                for member in _names(get_nested_value(child, field), item_key)
                            )
            self._groups[cache_key] = result
        return self._groups[cache_key]

    def _expand(
        self, names: List[str], groups: List[GroupRef], item_key: str, case_sensitive: bool
    ) -> Tuple[Set[str], List[str]]:
        index = self._group_index(groups, item_key, case_sensitive)
        leaves: Set[str] = set()
        errors: List[str] = []
        visited: Set[str] = set()
        active: Set[str] = set()
        pending = [(name, False) for name in reversed(names)]
        while pending:
            name, closing = pending.pop()
            key = _key(name, case_sensitive)
            if closing:
                active.remove(key)
                visited.add(key)
                continue
            if key not in index:
                leaves.add(key)
            elif key in active:
                errors.append(f"ciclo en grupo '{name}'")
            elif key not in visited:
                active.add(key)
                pending.append((name, True))
                pending.extend((member, False) for member in reversed(index[key]))
        return leaves, errors

    def evaluate(
        self, operator: str, record: Dict[str, Any], node: Dict[str, Any], check: CheckCallback
    ) -> Tuple[bool, str]:
        node_id = id(node)
        if node_id not in self._configs:
            self._configs[node_id] = validate_relational_check(node)
        config = self._configs[node_id]
        observed = get_nested_value(record, node["field"])
        if isinstance(config, UniqueConfig):
            if observed is None or not str(observed).strip():
                return False, "Identificador no configurado"
            if config.prerequisite and not check(record, config.prerequisite)[0]:
                return False, "No se puede comparar: no se cumple la condición previa."
            try:
                signature = _signature(record, config.signature)
            except ValueError as exc:
                return False, f"No se puede comparar: {exc}"
            cache_key = repr(config)
            if cache_key not in self._duplicates:
                duplicates: Dict[Tuple[Any, ...], List[str]] = {}
                errors = []
                identities: Set[str] = set()
                for item in self.entities.get(config.source.entity, []):
                    identity = get_nested_value(item, config.source.key)
                    if identity is None or not str(identity).strip():
                        raise ValueError(f"Registro sin identidad '{config.source.key}' en '{config.source.entity}'.")
                    identity_key = _key(identity, config.case_sensitive)
                    if identity_key in identities:
                        raise DuplicateEntityIdentityError(
                            f"Identificador duplicado en '{config.source.entity}': '{identity}'."
                        )
                    identities.add(identity_key)
                    try:
                        key = _signature(item, config.signature)
                    except _NotComparable:
                        continue
                    except ValueError as exc:
                        errors.append(f"{identity}: {exc}")
                        continue
                    if config.prerequisite and not check(item, config.prerequisite)[0]:
                        errors.append(f"{identity}: no se cumple la condición previa")
                        continue
                    duplicates.setdefault(key, []).append(str(identity))
                self._duplicates[cache_key] = duplicates, errors
            duplicates, errors = self._duplicates[cache_key]
            names = duplicates.get(signature, [])
            same_collection = record.get("__entity__", self.primary_entity) == config.source.entity
            duplicated = len(names) > 1 if same_collection else bool(names)
            if duplicated:
                return False, f"Duplicados: {', '.join(names)}"
            if errors:
                return False, "Comparación incompleta: " + "; ".join(errors)
            return True, "Sin duplicados"

        if isinstance(config, ReferencedConfig):
            cache_key = repr(config)
            if cache_key not in self._references:
                names = [name for source in config.sources for item in self.entities.get(source.entity, [])
                         for field in source.fields for name in _names(get_nested_value(item, field), config.item_key)]
                self._references[cache_key] = self._expand(
                    names, config.groups, config.item_key, config.case_sensitive
                )
            used, errors = self._references[cache_key]
            if errors:
                return False, "Referencias indeterminadas: " + "; ".join(sorted(set(errors)))
            if observed is None or not str(observed).strip():
                return False, "Identificador no configurado"
            if _key(observed, config.case_sensitive) in used:
                return True, "Referenciado"
            source = EntityRef.model_validate({
                "__entity__": record.get("__entity__", self.primary_entity), "key": node["field"],
            })
            unknown = used - self._index(source, config.case_sensitive).keys()
            unknown -= {_key(value, config.case_sensitive) for value in config.allowed_literals}
            if unknown:
                return False, "Referencias no resolubles: " + ", ".join(sorted(unknown))
            return False, "Sin referencia"

        names, errors = self._expand(
            _names(observed, config.item_key), config.groups, config.item_key, config.case_sensitive
        )
        if errors:
            return False, "; ".join(errors)
        if not names:
            return False, "No hay referencias resolubles"
        target = self._index(config.target, config.case_sensitive)
        if isinstance(config, SubsetConfig):
            unknown = names - target.keys()
            return (False, "Referencias fuera del conjunto: " + ", ".join(sorted(unknown))) if unknown else (
                True, "Todas las referencias pertenecen al conjunto"
            )
        if isinstance(config, ResolveConfig):
            forbidden = names & {_key(name, config.case_sensitive) for name in config.forbidden}
            allowed = {_key(name, config.case_sensitive) for name in config.allowed_literals}
            unknown = names - target.keys() - allowed - forbidden
            problems = []
            if forbidden:
                problems.append("Valores prohibidos: " + ", ".join(sorted(forbidden)))
            if unknown:
                problems.append("Referencias no resolubles: " + ", ".join(sorted(unknown)))
            if config.check:
                for name in sorted(names & target.keys() - forbidden):
                    passed, details = check(target[name], config.check)
                    if not passed:
                        reasons = [
                            f"{detail.field}: {protect_evidence_value(detail.field, detail.reason)}"
                            for detail in details
                            if not detail.passed and detail.contributes_to_failure
                        ]
                        problems.append(f"{name}: " + "; ".join(reasons))
            return (False, "; ".join(problems)) if problems else (True, "Referencias conformes")
        raise ValueError(f"Operador relacional no soportado: '{operator}'")
