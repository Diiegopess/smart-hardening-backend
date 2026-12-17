from abc import ABC, abstractmethod
import uuid
from typing import Any, Dict, List, Optional, Union


class BaseConfigFetcher(ABC):
    """Interfaz común para la extracción de configuración de dispositivos."""

    @abstractmethod
    async def fetch_endpoints_data(
        self,
        host: str,
        port: int,
        api_token: str,
        endpoint_targets: Optional[Dict[str, Optional[str]]] = None,
        endpoints: Optional[List[str]] = None,
        default_vdom: Optional[Union[str, uuid.UUID]] = None,
        fortios_version: Optional[str] = None,
        serial_number: Optional[str] = None,
        has_vdom_enabled: bool = True,
        api_capabilities: Optional[Dict[str, Any]] = None,
        normalize: bool = True,
    ) -> Dict[str, Any]:
        ...
