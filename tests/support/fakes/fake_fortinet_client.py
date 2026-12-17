import json
from copy import deepcopy
from typing import Any, Mapping


class FakeFortinetClient:
    """Fake asíncrono de consultas REST FortiOS que nunca abre conexiones."""

    def __init__(
        self,
        responses: Mapping[str, Any] | None = None,
        default_payload: Any | None = None,
    ) -> None:
        self.responses = {
            self._normalize_endpoint(endpoint): deepcopy(payload)
            for endpoint, payload in (responses or {}).items()
        }
        self.default_payload = (
            {} if default_payload is None else deepcopy(default_payload)
        )
        self.requests: list[dict[str, Any]] = []

    @staticmethod
    def _normalize_endpoint(endpoint: str) -> str:
        return endpoint.strip("/")

    async def request(
        self,
        method: str,
        endpoint: str,
        params: Mapping[str, Any] | None = None,
    ) -> Any:
        normalized_method = method.upper()
        if normalized_method != "GET":
            raise ValueError(f"Unsupported fake FortiOS method: {normalized_method}")

        normalized_endpoint = self._normalize_endpoint(endpoint)
        self.requests.append(
            {
                "method": normalized_method,
                "endpoint": normalized_endpoint,
                "params": dict(params or {}),
            }
        )
        payload = self.responses.get(normalized_endpoint, self.default_payload)
        return deepcopy(payload)

    async def get(
        self,
        endpoint: str,
        params: Mapping[str, Any] | None = None,
    ) -> Any:
        return await self.request("GET", endpoint, params)

    async def get_json(
        self,
        endpoint: str,
        params: Mapping[str, Any] | None = None,
    ) -> Any:
        return await self.get(endpoint, params)

    async def get_raw_text(
        self,
        endpoint: str,
        params: Mapping[str, Any] | None = None,
    ) -> str:
        payload = await self.get(endpoint, params)
        return payload if isinstance(payload, str) else json.dumps(payload)
