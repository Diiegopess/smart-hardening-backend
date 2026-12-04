# app/hardening/engine/partition.py
"""Aislamiento de recursos por partición lógica (VDOM, ADOM, etc.)."""

from typing import Any


def filter_partition_resources(
    data: Any,
    target_partition: str,
    *,
    require_owner: bool = False,
    partition_key: str = "vdom",
) -> Any:
    """Filtra particiones VDOM, ADOM, SYSTEM u otras usando ``partition_key``.

    Conserva la forma del dump sin modificarlo. ``require_owner`` excluye
    registros sin propietario; por defecto se conserva el contexto ya aislado.
    """
    def belongs_to_partition(record: Any) -> bool:
        if not isinstance(record, dict):
            return not require_owner
        owner = record.get(partition_key)
        if owner is None or owner == "":
            return not require_owner
        return owner == target_partition

    if isinstance(data, list):
        return [record for record in data if belongs_to_partition(record)]
    if isinstance(data, dict):
        if partition_key in data:
            return dict(data) if belongs_to_partition(data) else {}
        if data and all(isinstance(record, dict) for record in data.values()):
            return {
                key: record for key, record in data.items()
                if belongs_to_partition(record)
            }
    return data