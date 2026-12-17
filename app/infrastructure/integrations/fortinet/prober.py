# app/infrastructure/integrations/fortinet/prober.py

import ssl
import time
import logging
import re
from typing import Any, Dict, Optional, Union
import httpx
from app.core.config import settings
from app.infrastructure.integrations.exceptions import IntegrationConnectionError
from app.infrastructure.integrations.fortinet.schemas import FortiGateConnectivityResult
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider
from app.devices.models import PlatformType

logger = logging.getLogger(__name__)


class FortinetProber:
    """Sonda rápida de diagnóstico y detección topológica de FortiOS."""

    def __init__(
        self,
        timeout_seconds: float = 10.0,
        verify_ssl: bool | None = None,
        ca_bundle: str | None = None,
        provider: Optional[FortinetSyntaxProvider] = None,
    ):
        self.timeout_seconds = timeout_seconds
        self.verify_ssl = (
            settings.FORTINET_VERIFY_SSL if verify_ssl is None else verify_ssl
        )
        self.ca_bundle = ca_bundle if ca_bundle is not None else getattr(settings, "FORTINET_CA_BUNDLE", None)
        self.provider = provider or FortinetSyntaxProvider()

    def _get_ssl_context(self) -> Union[ssl.SSLContext, bool]:
        if not self.verify_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        return ssl.create_default_context(cafile=self.ca_bundle)

    @staticmethod
    def _response_results(body: Any) -> Dict[str, Any]:
        if not isinstance(body, dict):
            return {}
        results = body.get("results")
        if isinstance(results, dict):
            return results
        if isinstance(results, list) and results and isinstance(results[0], dict):
            return results[0]
        return body

    @staticmethod
    def _normalize_vdom_mode(value: Any) -> Optional[str]:
        if isinstance(value, bool):
            return "multi-vdom" if value else "standalone"
        if value is None:
            return None
        mode = str(value).strip().lower().replace("_", "-")
        if mode in {"multi-vdom", "split-vdom", "multi", "enabled", "enable", "1"}:
            return "multi-vdom"
        if mode in {"no-vdom", "standalone", "normal", "disabled", "disable", "0"}:
            return "standalone"
        return None

    @classmethod
    def _extract_vdom_mode(cls, *sources: Dict[str, Any]) -> Optional[str]:
        for source in sources:
            for key in ("vdom_mode", "vdom-mode"):
                mode = cls._normalize_vdom_mode(source.get(key))
                if mode:
                    return mode
        return None

    @staticmethod
    def _status_value(*sources: Dict[str, Any], keys: tuple[str, ...]) -> Any:
        for source in sources:
            for key in keys:
                value = source.get(key)
                if value is not None and value != "":
                    return value
        return None

    @staticmethod
    def _disk_status(value: Any) -> Optional[bool]:
        if value is None:
            return None
        if isinstance(value, bool):
            return value
        normalized = str(value).strip().lower().replace("_", " ").replace("-", " ")
        if normalized in {"1", "true", "yes", "available", "present", "enabled", "enable"}:
            return True
        if normalized in {"0", "false", "no", "not available", "none", "absent", "disabled", "disable"}:
            return False
        logger.warning("Unrecognized FortiOS disk status: %r", value)
        return None

    @staticmethod
    def _max_vdoms(value: Any) -> Optional[int]:
        if value is None:
            return None
        if not isinstance(value, bool) and re.fullmatch(r"\d+", str(value).strip()):
            return int(value)
        logger.warning("Invalid FortiOS max_vdoms: %r", value)
        return None

    @staticmethod
    def _platform_type(value: Any) -> Optional[PlatformType]:
        if isinstance(value, bool):
            return PlatformType.VIRTUAL if value else PlatformType.HARDWARE
        if value is not None:
            normalized = str(value).strip().lower()
            if normalized in {"virtual", "vm", "true", "1"}:
                return PlatformType.VIRTUAL
            if normalized in {"hardware", "physical", "false", "0"}:
                return PlatformType.HARDWARE
            logger.warning("Unrecognized FortiOS platform type: %r", value)
        return None

    async def probe_registration(
        self, host: str, port: int, api_token: str
    ) -> FortiGateConnectivityResult:
        """Sondea status y resuelve capacidades del catálogo sin probar endpoints."""
        return await self.probe(host=host, port=port, api_token=api_token)

    async def probe(
        self, host: str, port: int, api_token: str
    ) -> FortiGateConnectivityResult:
        base_url = f"https://{host}:{port}/api/v2"

        headers = {
            "Authorization": f"Bearer {api_token}",
            "Accept": "application/json",
        }
        params: Dict[str, Any] = {}

        ssl_verify = self._get_ssl_context()
        start = time.perf_counter()
        
        try:
            async with httpx.AsyncClient(
                verify=ssl_verify,
                http1=True,
                timeout=httpx.Timeout(self.timeout_seconds),
            ) as client:
                # 1. Consulta de estado y versión
                status_url = f"{base_url}/monitor/system/status"
                res = await client.get(status_url, headers=headers, params=params)
                latency = round((time.perf_counter() - start) * 1000, 2)

                if res.status_code == 200:
                    response_body = res.json()
                    raw_body = response_body if isinstance(response_body, dict) else {}
                    results = self._response_results(raw_body)

                    # Serial y versión (pueden venir en la raíz o en results según el firmware)
                    serial = self._status_value(
                        results, raw_body, keys=("serial", "serial_number")
                    )
                    version = self._status_value(
                        results, raw_body, keys=("version", "os_version")
                    )
                    model = self._status_value(
                        results, raw_body, keys=("hardware_model", "model", "model_name")
                    )
                    model_number = self._status_value(
                        results, raw_body, keys=("model_number",)
                    )
                    if model and model_number and str(model_number) not in str(model):
                        model = f"{model} {model_number}"
                    detected_device_type = str(model).strip() if model else "FortiGate"
                    platform_type = self._platform_type(self._status_value(
                        results, raw_body, keys=("platform_type", "vm"),
                    ))
                    has_disk = self._disk_status(self._status_value(
                        results, raw_body,
                        keys=("has_disk", "log_disk_status", "log-disk-status", "disk"),
                    ))
                    max_vdoms = self._max_vdoms(self._status_value(
                        results, raw_body,
                        keys=("max_vdoms", "vdom_max", "vdom-max", "vdom_limit"),
                    ))
                    api_capabilities = None
                    try:
                        api_capabilities = self.provider.get_api_capabilities(version)
                    except ValueError as exc:
                        logger.warning("API capabilities unavailable for %s:%s: %s", host, port, exc)

                    vdom_mode = self._extract_vdom_mode(results, raw_body)
                    if vdom_mode is None:
                        try:
                            global_res = await client.get(
                                f"{base_url}/cmdb/system/global",
                                headers=headers,
                                params=params,
                            )
                            if global_res.status_code == 200:
                                global_body = global_res.json()
                                vdom_mode = self._extract_vdom_mode(
                                    self._response_results(global_body),
                                    global_body,
                                )
                        except (httpx.HTTPError, ValueError) as exc:
                            logger.warning("Could not read FortiOS global VDOM mode: %s", exc)

                    if vdom_mode is None:
                        try:
                            vdom_res = await client.get(
                                f"{base_url}/cmdb/system/vdom",
                                headers=headers,
                                params=params,
                            )
                            if vdom_res.status_code == 200:
                                vdom_body = vdom_res.json()
                                vdom_results = (
                                    vdom_body.get("results")
                                    if isinstance(vdom_body, dict)
                                    else None
                                )
                                if isinstance(vdom_results, list) and len(vdom_results) > 1:
                                    vdom_mode = "multi-vdom"
                                if (
                                    not serial
                                    and isinstance(vdom_body, dict)
                                    and vdom_body.get("serial")
                                ):
                                    serial = vdom_body["serial"]
                        except (httpx.HTTPError, ValueError) as exc:
                            logger.warning("Could not read FortiOS VDOM inventory: %s", exc)

                    return FortiGateConnectivityResult(
                        is_reachable=True,
                        status_code=200,
                        serial_number=serial,
                        detected_version=version,
                        detected_device_type=detected_device_type,
                        hardware_model=str(model).strip() if model else None,
                        platform_type=platform_type,
                        os_version=version,
                        has_disk=has_disk,
                        max_vdoms=max_vdoms,
                        api_capabilities=api_capabilities,
                        vdom_mode=vdom_mode,
                        latency_ms=round((time.perf_counter() - start) * 1000, 2),
                    )

                logger.warning(
                    "FortiGate connectivity probe rejected for %s:%s with HTTP %s",
                    host,
                    port,
                    res.status_code,
                )
                return FortiGateConnectivityResult(
                    is_reachable=False,
                    status_code=res.status_code,
                    latency_ms=latency,
                    error_message=(
                        f"FortiGate respondió HTTP {res.status_code}. "
                        "Verifica el token API, sus permisos y el acceso de "
                        "administración desde la IP del servidor."
                    ),
                )
        except httpx.TimeoutException as exc:
            logger.warning(
                "FortiGate connectivity probe timed out for %s:%s after %s seconds",
                host,
                port,
                self.timeout_seconds,
            )
            raise IntegrationConnectionError(
                f"FortiGate probe timed out after {self.timeout_seconds:g} seconds.",
                details={
                    "host": host,
                    "port": port,
                    "timeout_seconds": self.timeout_seconds,
                },
            ) from exc
        except (httpx.HTTPError, ValueError, ssl.SSLError) as e:
            details = str(e).strip() or repr(e)
            logger.warning(
                "FortiGate connectivity probe failed for %s:%s (%s): %s",
                host,
                port,
                type(e).__name__,
                details,
                exc_info=True,
            )
            return FortiGateConnectivityResult(
                is_reachable=False,
                status_code=502,
                error_message=(
                    f"No se pudo completar la conexión HTTPS con {host}:{port} "
                    f"({type(e).__name__}). {details}. Verifica el puerto, el "
                    "certificado TLS, la conectividad y los permisos del token API."
                ),
            )