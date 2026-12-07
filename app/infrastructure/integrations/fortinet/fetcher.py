import asyncio
import json
import logging
from typing import Any, Dict, List, Optional, Tuple, Union
import uuid

from app.core.config import settings
from app.infrastructure.integrations.base import BaseConfigFetcher
from app.infrastructure.integrations.exceptions import IntegrationHTTPError
from app.infrastructure.integrations.fortinet.client import FortiOSRawHttpClient
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider

logger = logging.getLogger(__name__)


class FortinetConfigFetcher(BaseConfigFetcher):
    """Extractor desacoplado para consultas CMDB/REST en FortiOS con normalización en vivo."""

    def __init__(
        self,
        timeout_seconds: float = 30.0,
        verify_ssl: bool | None = None,
        ca_bundle: str | None = None,
        provider: Optional[FortinetSyntaxProvider] = None,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.verify_ssl = (
            settings.FORTINET_VERIFY_SSL if verify_ssl is None else verify_ssl
        )
        self.ca_bundle = (
            ca_bundle if ca_bundle is not None else getattr(settings, "FORTINET_CA_BUNDLE", None)
        )
        self.provider = provider or FortinetSyntaxProvider()

    @staticmethod
    def _build_resolved_targets(
        endpoint_targets: Optional[Dict[str, Optional[str]]],
        endpoints: Optional[List[str]],
        default_vdom: Optional[Union[str, uuid.UUID]],
    ) -> Dict[str, Optional[str]]:
        resolved: Dict[str, Optional[str]] = {}
        if endpoint_targets:
            for ep, vdom_val in endpoint_targets.items():
                resolved[ep.lstrip("/")] = str(vdom_val).strip() if vdom_val else None
        if endpoints:
            fallback_vdom = str(default_vdom).strip() if default_vdom else None
            for ep in endpoints:
                clean_ep = ep.lstrip("/")
                if clean_ep not in resolved:
                    resolved[clean_ep] = fallback_vdom
        return resolved

    def _resolve_request_spec(
        self,
        raw_endpoint: str,
        target_vdom: Optional[str],
        fortios_version: Optional[str],
        has_vdom_enabled: bool,
        api_capabilities: Optional[Dict[str, Any]],
    ) -> Tuple[str, Dict[str, Any]]:
        if api_capabilities is not None:
            capability = api_capabilities.get(raw_endpoint)
            if not isinstance(capability, dict) or not capability.get("endpoint"):
                logger.error("Missing persisted API capability for %s", raw_endpoint)
                raise ValueError(f"Missing persisted API capability: {raw_endpoint}")
            resolved_ep = capability["endpoint"]
            query_params = dict(capability.get("params", {}))
            scope_ctx = capability.get("scope_context", "vdom")
            if not has_vdom_enabled or scope_ctx in ("chassis", "management"):
                effective_vdom = None
            else:
                effective_vdom = target_vdom
        else:
            resolved_ep, query_params, effective_vdom = self.provider.resolve_endpoint(
                raw_endpoint=raw_endpoint,
                fortios_version=fortios_version,
                target_vdom=target_vdom,
                has_vdom_enabled=has_vdom_enabled,
            )

        if effective_vdom:
            query_params["vdom"] = effective_vdom
        return resolved_ep, query_params

    @staticmethod
    def _raise_enriched_http_error(
        exc: IntegrationHTTPError,
        resolved_ep: str,
        raw_endpoint: str,
        query_params: Dict[str, Any],
    ) -> None:
        effective_vdom = query_params.get("vdom") or "default"
        logger.error(
            "[FETCHER ERROR] Fallo al consultar '%s' (entidad '%s') con vdom='%s': Status %s",
            resolved_ep,
            raw_endpoint,
            effective_vdom,
            exc.status_code,
        )
        response_body = exc.message.partition(": ")[2] or exc.message
        context = (
            f"No se pudo consultar el endpoint '{resolved_ep}' "
            f"(entidad '{raw_endpoint}') en el contexto VDOM '{effective_vdom}'."
        )
        if str(effective_vdom).lower() == "global" and exc.status_code == 424:
            context += " Asegúrese de que el token de API tenga permisos sobre la partición global."

        raise IntegrationHTTPError(
            status_code=exc.status_code,
            message=f"{context} Detalle FortiOS: {response_body}",
            details=exc.details,
        ) from exc

    async def _fetch_single(
        self,
        client: FortiOSRawHttpClient,
        raw_endpoint: str,
        target_vdom: Optional[str],
        fortios_version: Optional[str],
        has_vdom_enabled: bool,
        api_capabilities: Optional[Dict[str, Any]],
        normalize: bool,
    ) -> Tuple[str, Any]:
        resolved_ep, query_params = self._resolve_request_spec(
            raw_endpoint=raw_endpoint,
            target_vdom=target_vdom,
            fortios_version=fortios_version,
            has_vdom_enabled=has_vdom_enabled,
            api_capabilities=api_capabilities,
        )
        try:
            raw_json = await client.get_raw_text(endpoint=resolved_ep, params=query_params)
            res_data = json.loads(raw_json)
            if normalize:
                res_data = self.provider.normalize_payload(
                    entity_key=raw_endpoint,
                    payload=res_data,
                    fw_version=fortios_version,
                )
            return raw_endpoint, res_data
        except IntegrationHTTPError as exc:
            self._raise_enriched_http_error(exc, resolved_ep, raw_endpoint, query_params)
            raise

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
        """Consulta endpoints REST en paralelo y normaliza aliases/defaults según FortiOS."""
        client = FortiOSRawHttpClient(
            host=host,
            port=port,
            token=api_token,
            verify_ssl=self.verify_ssl,
            ca_bundle=self.ca_bundle,
            timeout=self.timeout_seconds,
        )
        resolved_targets = self._build_resolved_targets(
            endpoint_targets, endpoints, default_vdom
        )
        if not resolved_targets:
            return {}

        tasks = [
            self._fetch_single(
                client=client,
                raw_endpoint=raw_endpoint,
                target_vdom=target_vdom,
                fortios_version=fortios_version,
                has_vdom_enabled=has_vdom_enabled,
                api_capabilities=api_capabilities,
                normalize=normalize,
            )
            for raw_endpoint, target_vdom in resolved_targets.items()
        ]
        results = await asyncio.gather(*tasks)
        return dict(results)