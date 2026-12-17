# app/infrastructure/integrations/factory.py

from app.infrastructure.integrations.base import BaseConfigFetcher
from app.infrastructure.integrations.fortinet.client import FortiOSRawHttpClient
from app.infrastructure.integrations.fortinet.fetcher import FortinetConfigFetcher
from app.infrastructure.integrations.fortinet.normalizers.network_normalizer import (
    FortinetNetworkNormalizer,
)
from app.infrastructure.integrations.fortinet.prober import FortinetProber
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider


class DeviceFetcherFactory:
    """Selecciona el extractor de configuración para el tipo de dispositivo."""

    @staticmethod
    def get_fetcher(device_type: str) -> BaseConfigFetcher:
        """Retorna el fetcher Fortinet, adaptador disponible por ahora."""
        return FortinetConfigFetcher()


class FortinetFactory:
    """Factoría unificada para clientes, extractores, normalizadores y sondeadores de Fortinet."""

    @staticmethod
    def get_raw_client(
        host: str,
        port: int,
        api_token: str,
        ca_bundle: str | None = None,
        timeout: float = 30.0,
    ) -> FortiOSRawHttpClient:
        """Instancia el cliente HTTP síncrono/asíncrono de bajo nivel."""
        return FortiOSRawHttpClient(
            host=host,
            port=port,
            token=api_token,
            ca_bundle=ca_bundle,
            timeout=timeout,
        )

    @staticmethod
    def get_prober(timeout_seconds: float = 5.0) -> FortinetProber:
        """Instancia el verificador de conectividad."""
        return FortinetProber(timeout_seconds=timeout_seconds)

    @staticmethod
    def get_syntax_provider() -> FortinetSyntaxProvider:
        """Instancia el proveedor de resolución sintáctica y familias de hardware."""
        return FortinetSyntaxProvider()

    @staticmethod
    def get_network_normalizer() -> FortinetNetworkNormalizer:
        """Instancia el normalizador de interfaces y topología de red."""
        return FortinetNetworkNormalizer()

    @classmethod
    def get_config_fetcher(
        cls,
        timeout_seconds: float = 30.0,
        verify_ssl: bool | None = None,
        ca_bundle: str | None = None,
        provider: FortinetSyntaxProvider | None = None,
    ) -> FortinetConfigFetcher:
        """Instancia el extractor CMDB configurado con su proveedor de sintaxis."""
        return FortinetConfigFetcher(
            timeout_seconds=timeout_seconds,
            verify_ssl=verify_ssl,
            ca_bundle=ca_bundle,
            provider=provider or cls.get_syntax_provider(),
        )