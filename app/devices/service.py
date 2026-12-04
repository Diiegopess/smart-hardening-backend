"""
Servicio de Negocio para el Dominio de Dispositivos (Chasis Fortinet).
"""

import uuid
import logging
import ssl
from typing import Any, NamedTuple, Optional, Protocol, Sequence
import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.events.base import DomainEvent, EventMetadata
from app.core.events.interfaces import IEventPublisher
from app.core.security import decrypt_secret, encrypt_secret
from app.infrastructure.integrations.exceptions import IntegrationConnectionError, IntegrationError
from app.infrastructure.integrations.base import BaseConfigFetcher
from app.infrastructure.integrations.fortinet.fetcher import FortinetConfigFetcher
from app.infrastructure.integrations.fortinet.normalizers.network_normalizer import FortinetNetworkNormalizer
from app.infrastructure.integrations.fortinet.prober import FortinetProber
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider
from app.infrastructure.cache.redis import get_device_operation_statuses
from app.devices.exceptions import (
    ConfigDeviceMismatchError,
    DeviceAlreadyExistsError,
    DeviceConnectionError,
    DeviceIdentityMismatchError,
    DeviceNotFoundError,
    InvalidDeviceConfigFileError,
    LiveDeviceConfigRefreshError,
    OfflineDeviceOperationError,
)
from app.devices.models import (
    DevicePartition,
    Device,
    DeviceRegistrationSource,
    DeviceType,
    PartitionKind,
)
from app.devices.repository import DeviceRepository
from app.devices.schemas import (
    ConfigFileInspectionResponse,
    ConfigFileMetadata,
    ConnectivityCheckResult,
    DeviceCreate,
    DiscoveredDeviceInterface,
    DeviceInterfaceCreate,
    DevicePartitionCreate,
    DevicePartitionSyncResult,
    DeviceUpdate,
    InitialConfigAudit,
)

logger = logging.getLogger(__name__)


class ConfigRefreshResult(NamedTuple):
    device: Device
    config_meta: ConfigFileMetadata
    audits: list[InitialConfigAudit]
    previous_version: str
    added_partitions: list[str]
    deactivated_partitions: list[str]


class ClientsPort(Protocol):
    async def validate_client_is_active(self, client_id: uuid.UUID) -> None: ...


class ConfigInspectorPort(Protocol):
    """Puerto para extraer metadatos de un backup .conf (implementado vía fachada de Hardening)."""

    def inspect_config(
        self, file_content: str, filename: Optional[str] = None
    ) -> ConfigFileMetadata: ...


class ConfigAuditPort(Protocol):
    """Puerto para generar los snapshots de hardening iniciales de un dispositivo offline.

    No debe confirmar la transacción: el registro y sus snapshots se persisten de forma atómica.
    """

    async def audit_registered_config(
        self,
        file_content: str,
        device_id: uuid.UUID,
        partition_targets: list[tuple[uuid.UUID, str]],
        has_partitions_enabled: bool,
        executed_by: Optional[uuid.UUID] = None,
    ) -> list[InitialConfigAudit]: ...


class LiveDeviceAuditPort(Protocol):
    """Guarda snapshots iniciales sin commit; devuelve el último ID por compatibilidad."""

    async def audit_registered_device(
        self, device_id: uuid.UUID, executed_by: Optional[uuid.UUID] = None
    ) -> uuid.UUID: ...


class DeviceService:
    def __init__(
        self,
        db: AsyncSession,
        clients_api: ClientsPort,
        prober: Optional[FortinetProber] = None,
        publisher: Optional[IEventPublisher] = None,
        config_inspector: Optional[ConfigInspectorPort] = None,
        config_auditor: Optional[ConfigAuditPort] = None,
        fetcher: Optional[BaseConfigFetcher] = None,
        syntax_provider: Optional[FortinetSyntaxProvider] = None,
        live_auditor: Optional[LiveDeviceAuditPort] = None,
        lock_client: Any = None,
    ):
        self.db = db
        self.prober = prober or FortinetProber()
        self.publisher = publisher
        self.repo = DeviceRepository(db)
        self.clients_api = clients_api
        self.config_inspector = config_inspector
        self.config_auditor = config_auditor
        self.syntax_provider = syntax_provider or FortinetSyntaxProvider()
        self.fetcher = fetcher or FortinetConfigFetcher(provider=self.syntax_provider)
        self.network_normalizer = FortinetNetworkNormalizer()
        self.live_auditor = live_auditor
        self.lock_client = lock_client

    def _sanitize_error_msg(self, msg: Optional[str]) -> Optional[str]:
        if not msg:
            return None
        return msg.encode("utf-8", errors="replace").decode("utf-8")

    async def test_connectivity(
        self, host: str, port: int, api_token: str
    ) -> ConnectivityCheckResult:
        result = await self._test_connectivity_status(host, port, api_token)
        if result.is_reachable:
            try:
                await self._discover_inventory(host, port, api_token, result)
            except DeviceConnectionError as exc:
                logger.warning("Connectivity inventory discovery failed for %s", host, exc_info=True)
                result.is_reachable = False
                result.status_code = 502
                result.error_message = self._sanitize_error_msg(str(exc))
        return result

    async def _test_connectivity_status(
        self, host: str, port: int, api_token: str
    ) -> ConnectivityCheckResult:
        try:
            result = await self.prober.probe(
                host=host, port=port, api_token=api_token
            )
        except IntegrationConnectionError as exc:
            return ConnectivityCheckResult(
                is_reachable=False,
                status_code=502,
                error_message=self._sanitize_error_msg(str(exc)),
            )
        if not result.is_reachable and result.error_message:
            result.error_message = self._sanitize_error_msg(result.error_message)
        return ConnectivityCheckResult.model_validate(result.model_dump())

    async def test_existing_device_connectivity(
        self, device_id: uuid.UUID
    ) -> ConnectivityCheckResult:
        device = await self.get_by_id_or_fail(device_id)
        self._ensure_online_device(device)
        if not device.is_active:
            raise DeviceConnectionError(
                message="No se puede consultar un dispositivo inactivo."
            )
        decrypted_token = decrypt_secret(device.encrypted_api_token) if device.encrypted_api_token else ""
        return await self.test_connectivity(
            host=device.host,
            port=device.port,
            api_token=decrypted_token,
        )

    async def get_by_id_or_fail(self, device_id: uuid.UUID) -> Device:
        device = await self.repo.get_by_id(device_id)
        if not device:
            raise DeviceNotFoundError()
        return device

    async def get_device_for_response(self, device_id: uuid.UUID) -> Device:
        device = await self.get_by_id_or_fail(device_id)
        await self._attach_operation_status([device])
        return device

    async def _attach_operation_status(self, devices: Sequence[Device]) -> None:
        statuses = await get_device_operation_statuses(
            self.lock_client, [device.id for device in devices]
        )
        for device in devices:
            active_operation = statuses[str(device.id)]
            device.active_operation = active_operation
            device.is_live_audit_running = active_operation == "live_audit"

    async def get_multi(
        self, 
        skip: int = 0, 
        limit: int = 50,
        client_id: Optional[uuid.UUID] = None,
        assigned_client_ids: Optional[list[uuid.UUID]] = None,
    ) -> Sequence[Device]:
        """Obtiene la lista de dispositivos delegando el filtro por cliente al repositorio."""
        devices = await self.repo.get_multi(
            skip=skip,
            limit=limit,
            client_id=client_id,
            assigned_client_ids=assigned_client_ids,
        )
        await self._attach_operation_status(devices)
        return devices

    @staticmethod
    def _clean_version(raw_version: Optional[str]) -> str:
        """Limpia cadenas como 'v7.2.13', 'v7.4.0,build2463' dejándolas en '7.2.13'."""
        if not raw_version:
            return "7.2.0"
        clean = raw_version.strip().lstrip("vV")
        # Elimina sufijos como ,buildXXXX o -buildXXXX
        return clean.split(",", 1)[0].split("-", 1)[0].strip()

    def _resolve_api_capabilities(
        self, os_version: str, device_type: DeviceType
    ) -> Optional[dict[str, Any]]:
        try:
            return self.syntax_provider.get_api_capabilities(os_version, device_type.value)
        except ValueError as exc:
            logger.warning("Device API capabilities unavailable: %s", exc)
            return None

    def _apply_observed_metadata(
        self,
        device: Device,
        result: ConnectivityCheckResult,
        *,
        force_capabilities_refresh: bool = False,
    ) -> None:
        raw_version = result.os_version or result.detected_version
        version = self._clean_version(raw_version) if raw_version else device.os_version
        if version != self._clean_version(device.os_version) or force_capabilities_refresh:
            device.api_capabilities = self._resolve_api_capabilities(version, device.device_type)
        device.os_version = version
        for field in ("hardware_model", "platform_type", "has_disk", "max_vdoms"):
            value = getattr(result, field)
            if value is not None:
                setattr(device, field, value)
        if result.vdom_mode in {"multi-vdom", "standalone"}:
            device.has_partitions_enabled = result.vdom_mode == "multi-vdom"

    @classmethod
    def _interface_inventory_records(
        cls, payload: Any, vdom: Optional[str] = None
    ) -> list[dict[str, Any]]:
        """Valida el inventario antes de permitir un reemplazo destructivo."""
        if isinstance(payload, list):
            return [
                record for item in payload
                for record in cls._interface_inventory_records(item, vdom)
            ]
        if isinstance(payload, dict):
            if "results" in payload:
                if payload.get("limit_reached") is True:
                    raise DeviceConnectionError(message="El inventario de interfaces está incompleto.")
                if (
                    payload.get("status", "success") != "success"
                    or payload.get("http_status") not in (None, 200)
                ):
                    raise DeviceConnectionError(message="Falló la lectura del inventario de interfaces.")
                return cls._interface_inventory_records(
                    payload["results"], payload.get("vdom") or vdom
                )
            if (
                isinstance(payload.get("name"), str) and payload["name"].strip()
                and isinstance(payload.get("type"), str) and payload["type"].strip()
                and (payload.get("vdom", vdom) is None or isinstance(payload.get("vdom", vdom), str))
            ):
                return [{**payload, "vdom": payload.get("vdom") or vdom}]
        raise DeviceConnectionError(message="El dispositivo devolvió un inventario de interfaces inválido.")

    async def _fetch_interface_records(
        self, host: str, port: int, token: str, version: str, multi_vdom: bool
    ) -> list[dict[str, Any]]:
        try:
            payloads = await self.fetcher.fetch_endpoints_data(
                host=host,
                port=port,
                api_token=token,
                endpoint_targets={
                    "system/interface": "*" if multi_vdom else None
                },
                fortios_version=version,
                has_vdom_enabled=multi_vdom,
            )
        except (IntegrationError, ValueError) as exc:
            logger.warning("Could not collect interfaces for device %s", host, exc_info=True)
            raise DeviceConnectionError(message="No se pudo consultar el inventario de interfaces.") from exc
        if not isinstance(payloads, dict):
            raise DeviceConnectionError(message="El dispositivo devolvió un inventario de interfaces inválido.")
        return self._interface_inventory_records(payloads.get("system/interface"))

    async def _discover_inventory(
        self, host: str, port: int, token: str, result: ConnectivityCheckResult,
        *, multi_vdom: Optional[bool] = None,
    ) -> None:
        multi = result.vdom_mode == "multi-vdom" if multi_vdom is None else multi_vdom
        version = self._clean_version(result.os_version or result.detected_version)
        if multi:
            try:
                payloads = await self.fetcher.fetch_endpoints_data(
                    host=host, port=port, api_token=token,
                    endpoint_targets={"cmdb/system/vdom": None},
                    fortios_version=version, has_vdom_enabled=True,
                )
            except (IntegrationError, ValueError) as exc:
                logger.warning("Could not discover VDOMs for %s", host, exc_info=True)
                raise DeviceConnectionError(
                    message="No se pudieron consultar las VDOMs. Verifica los permisos de lectura del token."
                ) from exc
            payload = payloads.get("cmdb/system/vdom") if isinstance(payloads, dict) else None
            if (
                not isinstance(payload, dict)
                or payload.get("status", "success") != "success"
                or payload.get("http_status") not in (None, 200)
                or payload.get("limit_reached") is True
                or not isinstance(payload.get("results"), list)
                or not payload["results"]
                or any(
                    not isinstance(item, dict)
                    or not isinstance(item.get("name"), str)
                    or not item["name"].strip()
                    for item in payload["results"]
                )
            ):
                raise DeviceConnectionError(message="El inventario de VDOMs es inválido o incompleto.")
            vdoms = list(dict.fromkeys(item["name"].strip() for item in payload["results"]))
        else:
            vdoms = ["root"]
        records = await self._fetch_interface_records(host, port, token, version, multi)
        interfaces: dict[str, DiscoveredDeviceInterface] = {}
        for interface in self.network_normalizer.normalize_interfaces(records):
            entry = DiscoveredDeviceInterface.model_validate(interface.model_dump())
            if entry.vdom is None and not multi:
                entry.vdom = "root"
            if entry.vdom and entry.vdom not in vdoms:
                raise DeviceConnectionError(
                    message=f"La interfaz {entry.name} referencia una VDOM no descubierta: {entry.vdom}."
                )
            if entry.name in interfaces and interfaces[entry.name] != entry:
                raise DeviceConnectionError(message="El inventario contiene interfaces duplicadas incompatibles.")
            interfaces[entry.name] = entry
        result.vdoms = vdoms
        result.interfaces = list(interfaces.values())

    async def _sync_observed_interfaces(
        self, device: Device, token: str,
        *, discovered: Optional[list[DiscoveredDeviceInterface]] = None,
    ) -> None:
        records = [] if discovered is not None else await self._fetch_interface_records(
            device.host, device.port, token, device.os_version, device.has_partitions_enabled
        )
        normalized = discovered if discovered is not None else self.network_normalizer.normalize_interfaces(records)
        partitions = {
            partition.name: partition.id
            for partition in await self.repo.list_partitions(device.id, active_only=True)
        }
        interfaces: dict[str, DeviceInterfaceCreate] = {}
        owners: dict[str, Optional[str]] = {}
        for interface in normalized:
            if interface.vdom and interface.vdom not in partitions:
                if discovered is not None:
                    raise DeviceConnectionError(
                        message=f"No se pudo vincular la interfaz {interface.name} a su VDOM {interface.vdom}."
                    )
                logger.warning(
                    "Interface %s references an unsynchronized VDOM %s on device %s",
                    interface.name, interface.vdom, device.id,
                )
            data = DeviceInterfaceCreate(
                name=interface.name,
                type=interface.type,
                role=interface.role,
                is_management=interface.is_management,
                partition_id=partitions.get(interface.vdom) if interface.vdom else None,
            )
            if data.name in interfaces and (
                interfaces[data.name] != data or owners[data.name] != interface.vdom
            ):
                raise DeviceConnectionError(message="El inventario contiene interfaces duplicadas incompatibles.")
            interfaces[data.name] = data
            owners[data.name] = interface.vdom
        await self.repo.sync_interfaces(device.id, list(interfaces.values()))

    async def sync_device(
        self,
        device_id: uuid.UUID,
        *,
        force_capabilities_refresh: bool = False,
    ) -> Device:
        """Actualiza metadata e inventario; el refresco forzado equivale a re-registro."""
        device = await self.get_by_id_or_fail(device_id)
        self._ensure_online_device(device)
        if not device.is_active or not device.encrypted_api_token:
            raise DeviceConnectionError(message="El dispositivo no está activo o no tiene credenciales.")
        if device.device_type is not DeviceType.FORTIGATE:
            raise DeviceConnectionError(message="La sincronización actual solo admite dispositivos FortiGate.")
        token = decrypt_secret(device.encrypted_api_token)
        try:
            result = await self._test_connectivity_status(device.host, device.port, token)
            if not result.is_reachable:
                raise DeviceConnectionError(message="No se pudo verificar la conectividad del dispositivo.")
            if not device.serial_number or result.serial_number != device.serial_number:
                raise DeviceIdentityMismatchError()
            self._apply_observed_metadata(
                device, result, force_capabilities_refresh=force_capabilities_refresh
            )
            await self._sync_observed_interfaces(device, token)
            await self.repo.update(device)
            await self.db.commit()
        except Exception:
            await self.db.rollback()
            logger.exception("Device synchronization failed for %s", device_id)
            raise
        await self.db.refresh(device)
        return device

    async def create_device(
        self,
        data: DeviceCreate,
        metadata: Optional[EventMetadata] = None,
        executed_by: Optional[uuid.UUID] = None,
    ) -> Device:
        """Crea el dispositivo, inventario y snapshot inicial antes de confirmar el registro."""
        if self.live_auditor is None:
            raise DeviceConnectionError(
                message="No está disponible la auditoría inicial; no se puede completar el registro."
            )
        existing = await self.repo.get_by_host(data.host)
        if existing:
            raise DeviceAlreadyExistsError()

        # 1. Validar cliente si fue provisto
        if data.client_id:
            await self.clients_api.validate_client_is_active(data.client_id)

        # 2. Verificar conectividad e identidad antes de registrar.
        discovered_serial = None
        discovered_version = None
        has_vdom_enabled = data.has_vdom_enabled

        try:
            probe_result = await self.prober.probe(
                host=data.host, port=data.port, api_token=data.api_token
            )
        except Exception as exc:
            logger.warning(
                "Connectivity probe failed while creating device %s.",
                data.host,
                exc_info=True,
            )
            raise DeviceConnectionError(
                message="No se puede registrar el dispositivo sin una prueba de conectividad exitosa."
            ) from exc

        if not probe_result.is_reachable:
            raise DeviceConnectionError(
                message="No se puede registrar el dispositivo sin una prueba de conectividad exitosa."
            )

        discovered_serial = probe_result.serial_number
        if discovered_serial and await self.repo.get_by_serial_number(discovered_serial):
            raise DeviceAlreadyExistsError(
                message=f"Ya existe un dispositivo registrado con el número de serie {discovered_serial}."
            )
        detected_vdom_mode = probe_result.vdom_mode
        if detected_vdom_mode == "multi-vdom":
            has_vdom_enabled = True
        elif detected_vdom_mode == "standalone":
            has_vdom_enabled = False

        if probe_result.os_version or probe_result.detected_version:
            discovered_version = self._clean_version(
                probe_result.os_version or probe_result.detected_version
            )

        encrypted_token = encrypt_secret(data.api_token)

        # 3. Persistir hardware físico con datos reales descubiertos
        effective_version = discovered_version or self._clean_version(data.fortios_version)
        observed = ConnectivityCheckResult.model_validate(probe_result.model_dump())
        await self._discover_inventory(
            data.host, data.port, data.api_token, observed,
            multi_vdom=has_vdom_enabled,
        )

        device = Device(
            name=data.name,
            host=data.host,
            port=data.port,
            encrypted_api_token=encrypted_token,
            os_version=effective_version,
            device_type=DeviceType.FORTIGATE,
            serial_number=discovered_serial,
            hardware_model=probe_result.hardware_model,
            has_disk=probe_result.has_disk,
            max_vdoms=probe_result.max_vdoms,
            platform_type=data.platform_type,
            has_partitions_enabled=has_vdom_enabled,
            is_active=data.is_active,
        )
        initial_partition_kind = data.partition_kind or (
            PartitionKind.VDOM if has_vdom_enabled else PartitionKind.DEFAULT
        )
        initial_partition_name = data.partition_name or (
            "root"
            if initial_partition_kind is PartitionKind.VDOM
            else initial_partition_kind.value
        )
        if not has_vdom_enabled:
            # Sin VDOMs todas las interfaces pertenecen a la única partición raíz.
            for entry in observed.interfaces:
                entry.vdom = initial_partition_name
        try:
            self._apply_observed_metadata(
                device,
                observed,
                force_capabilities_refresh=True,
            )
            created_device = await self.repo.create(device)
            self.db.add(
                DevicePartition(
                    device=created_device,
                    client_id=data.client_id,
                    name=initial_partition_name,
                    kind=initial_partition_kind,
                    is_root=True,
                    is_active=True,
                )
            )
            await self.db.flush()
            if has_vdom_enabled:
                await self.repo.sync_partitions(
                    created_device.id,
                    [(name, PartitionKind.VDOM, name.casefold() == "root") for name in observed.vdoms],
                    commit=False,
                )
            await self._sync_observed_interfaces(
                created_device, data.api_token, discovered=observed.interfaces
            )
            initial_audit_report_id = await self.live_auditor.audit_registered_device(
                created_device.id, executed_by=executed_by
            )
            await self.db.commit()
        except Exception:
            await self.db.rollback()
            logger.exception("Device registration failed for %s", data.host)
            raise
        await self.db.refresh(created_device)

        # 5. Publicar evento de dominio
        if self.publisher and metadata:
            event = DomainEvent(
                event_type="device.created",
                metadata=metadata,
                payload={
                    "device_id": str(created_device.id),
                    "name": created_device.name,
                    "host": created_device.host,
                    "serial_number": created_device.serial_number,
                    "fortios_version": created_device.os_version,
                    "has_vdom_enabled": created_device.has_partitions_enabled,
                    "initial_audit_report_id": str(initial_audit_report_id),
                },
            )
            await self.publisher.publish(
                stream_or_topic=getattr(
                    settings, "SYSTEM_EVENTS_STREAM_NAME", "stream:system_events"
                ),
                event=event,
            )

        return created_device

    @staticmethod
    def _ensure_online_device(device: Device) -> None:
        if device.registration_source is DeviceRegistrationSource.CONFIG_FILE or not device.host:
            raise OfflineDeviceOperationError()

    @staticmethod
    def _build_config_partitions(
        meta: ConfigFileMetadata, client_id: uuid.UUID
    ) -> list[DevicePartition]:
        names = list(dict.fromkeys(name.strip() for name in meta.partition_names if name.strip()))
        if not meta.vdom_enabled:
            return [
                DevicePartition(
                    client_id=client_id,
                    name=PartitionKind.DEFAULT.value,
                    kind=PartitionKind.DEFAULT,
                    is_root=True,
                    is_active=True,
                )
            ]
        if not names:
            names = ["root"]
        root_name = next((name for name in names if name.lower() == "root"), names[0])
        return [
            DevicePartition(
                client_id=client_id,
                name=name,
                kind=PartitionKind.VDOM,
                is_root=name == root_name,
                is_active=True,
            )
            for name in names
        ]

    @staticmethod
    def _normalize_manual_serial(provided: Optional[str]) -> Optional[str]:
        if not provided or not provided.strip():
            return None
        manual = FortinetSyntaxProvider.normalize_serial_number(provided)
        if manual is None:
            raise InvalidDeviceConfigFileError(
                message=f"'{provided.strip()}' no es un número de serie FortiGate válido."
            )
        return manual

    @classmethod
    def _resolve_config_serial(cls, detected: Optional[str], provided: Optional[str]) -> str:
        """Lógica híbrida: se usa el serial detectado en el archivo y, si no existe, el ingresado."""
        manual = cls._normalize_manual_serial(provided)
        if detected and manual and detected != manual:
            raise InvalidDeviceConfigFileError(
                message=(
                    f"El backup pertenece al equipo {detected}, pero se indicó el serial {manual}."
                )
            )
        serial = detected or manual
        if not serial:
            raise InvalidDeviceConfigFileError(
                message=(
                    "El backup no incluye el número de serie del equipo. "
                    "Indícalo manualmente para registrar el dispositivo."
                )
            )
        return serial

    def _inspect_config_or_fail(
        self, file_content: str, filename: Optional[str] = None
    ) -> ConfigFileMetadata:
        if self.config_inspector is None:
            raise InvalidDeviceConfigFileError(
                message="No hay un inspector de archivos de configuración disponible."
            )
        try:
            config_meta = self.config_inspector.inspect_config(file_content, filename)
        except ValueError as exc:
            raise InvalidDeviceConfigFileError(message=str(exc)) from exc
        if not config_meta.firmware_version:
            raise InvalidDeviceConfigFileError(
                message="El archivo no contiene el encabezado '#config-version' de FortiOS."
            )
        return config_meta

    async def _sync_config_interfaces(self, device: Device, config_meta: ConfigFileMetadata) -> None:
        interfaces = [
            interface.model_copy(update={
                "vdom": interface.vdom if config_meta.vdom_enabled else PartitionKind.DEFAULT.value,
            })
            for interface in config_meta.interfaces
        ]
        await self._sync_observed_interfaces(device, "", discovered=interfaces)

    async def inspect_config_file(
        self, file_content: str, filename: Optional[str] = None
    ) -> ConfigFileInspectionResponse:
        """Vista previa del backup: permite a la UI pedir el serial solo cuando no se detecta."""
        config_meta = self._inspect_config_or_fail(file_content, filename)
        serial = config_meta.serial_number
        return ConfigFileInspectionResponse(
            model=config_meta.model,
            firmware_version=self._clean_version(config_meta.firmware_version),
            build=config_meta.build,
            hostname=config_meta.hostname,
            serial_number=serial,
            serial_detected=bool(serial),
            vdom_enabled=config_meta.vdom_enabled,
            partition_names=config_meta.partition_names,
            already_registered=bool(serial and await self.repo.get_by_serial_number(serial)),
        )

    async def register_device_from_config(
        self,
        file_content: str,
        client_id: uuid.UUID,
        name: Optional[str] = None,
        metadata: Optional[EventMetadata] = None,
        executed_by: Optional[uuid.UUID] = None,
        serial_number: Optional[str] = None,
        filename: Optional[str] = None,
    ) -> tuple[Device, ConfigFileMetadata, list[InitialConfigAudit]]:
        """
        Registra un dispositivo offline desde un backup .conf, sincroniza sus particiones al
        cliente y genera los snapshots de hardening iniciales. Todo se confirma de forma atómica:
        si la auditoría falla, el dispositivo no queda registrado.

        El número de serie identifica al equipo y es el único control de duplicados: se detecta
        en el archivo o lo provee el usuario cuando el backup no lo incluye.
        """
        await self.clients_api.validate_client_is_active(client_id)
        config_meta = self._inspect_config_or_fail(file_content, filename)

        device_name = (name or config_meta.hostname or f"{config_meta.model}-offline").strip()[:150]
        if len(device_name) < 2:
            device_name = f"{config_meta.model}-offline"[:150]
        serial_number = self._resolve_config_serial(config_meta.serial_number, serial_number)
        config_meta.serial_number = serial_number
        if await self.repo.get_by_serial_number(serial_number):
            raise DeviceAlreadyExistsError(
                message=(
                    f"Ya existe un dispositivo registrado con el número de serie {serial_number}. "
                    "Usa la acción 'Actualizar' de ese dispositivo para tomar un nuevo snapshot."
                )
            )

        device = Device(
            name=device_name,
            host=None,
            port=None,
            encrypted_api_token=None,
            registration_source=DeviceRegistrationSource.CONFIG_FILE,
            device_type=DeviceType.FORTIGATE,
            os_version=self._clean_version(config_meta.firmware_version),
            api_capabilities=self._resolve_api_capabilities(
                self._clean_version(config_meta.firmware_version), DeviceType.FORTIGATE
            ),
            serial_number=serial_number,
            has_partitions_enabled=config_meta.vdom_enabled,
            is_active=True,
        )
        initial_audits: list[InitialConfigAudit] = []
        try:
            created_device = await self.repo.create(device)
            partitions = self._build_config_partitions(config_meta, client_id)
            for partition in partitions:
                partition.device = created_device
                self.db.add(partition)
            await self.db.flush()
            await self._sync_config_interfaces(created_device, config_meta)

            if self.config_auditor is not None:
                initial_audits = await self.config_auditor.audit_registered_config(
                    file_content=file_content,
                    device_id=created_device.id,
                    partition_targets=[(partition.id, partition.name) for partition in partitions],
                    has_partitions_enabled=created_device.has_partitions_enabled,
                    executed_by=executed_by,
                )
            await self.db.commit()
        except Exception:
            await self.db.rollback()
            raise
        await self.db.refresh(created_device)

        if self.publisher and metadata:
            event = DomainEvent(
                event_type="device.created",
                metadata=metadata,
                payload={
                    "device_id": str(created_device.id),
                    "name": created_device.name,
                    "host": None,
                    "serial_number": created_device.serial_number,
                    "registration_source": DeviceRegistrationSource.CONFIG_FILE.value,
                    "fortios_version": created_device.os_version,
                    "has_vdom_enabled": created_device.has_partitions_enabled,
                    "client_id": str(client_id),
                    "initial_audit_report_ids": [str(audit.report_id) for audit in initial_audits],
                },
            )
            await self.publisher.publish(
                stream_or_topic=getattr(
                    settings, "SYSTEM_EVENTS_STREAM_NAME", "stream:system_events"
                ),
                event=event,
            )

        return created_device, config_meta, initial_audits

    async def refresh_device_from_config(
        self,
        device_id: uuid.UUID,
        file_content: str,
        filename: Optional[str] = None,
        serial_number: Optional[str] = None,
        metadata: Optional[EventMetadata] = None,
        executed_by: Optional[uuid.UUID] = None,
    ) -> ConfigRefreshResult:
        """
        Actualiza un dispositivo offline con un backup más reciente del MISMO equipo: sincroniza
        versión de FortiOS y VDOMs, y genera un nuevo snapshot con los perfiles del sistema.
        Es atómico: si la auditoría falla no se aplica ningún cambio.
        """
        device = await self.get_by_id_or_fail(device_id)
        if device.registration_source is not DeviceRegistrationSource.CONFIG_FILE:
            raise LiveDeviceConfigRefreshError()
        if not device.is_active:
            raise OfflineDeviceOperationError(
                message="No se puede actualizar un dispositivo inactivo."
            )
        config_meta = self._inspect_config_or_fail(file_content, filename)

        if device.serial_number:
            expected = device.serial_number.strip().upper()
            # Si el archivo no declara serial, la identidad ya está fijada en el dispositivo.
            for candidate in (config_meta.serial_number, self._normalize_manual_serial(serial_number)):
                if candidate and candidate != expected:
                    raise ConfigDeviceMismatchError(expected_serial=expected, file_serial=candidate)
            resolved_serial = expected
        else:
            # Dispositivos heredados sin serial: se fija ahora con la misma lógica híbrida.
            resolved_serial = self._resolve_config_serial(config_meta.serial_number, serial_number)
            existing = await self.repo.get_by_serial_number(resolved_serial)
            if existing and existing.id != device.id:
                raise DeviceAlreadyExistsError(
                    message=(
                        f"El número de serie {resolved_serial} ya pertenece a otro dispositivo "
                        "registrado."
                    )
                )
        config_meta.serial_number = resolved_serial

        current_partitions = list(await self.repo.list_partitions(device.id))
        owner_client_id = next(
            (p.client_id for p in current_partitions if p.is_root and p.client_id),
            next((p.client_id for p in current_partitions if p.client_id), None),
        )
        if owner_client_id is None:
            raise OfflineDeviceOperationError(
                message="El dispositivo no tiene un cliente propietario asignado."
            )

        previous_version = device.os_version
        desired = self._build_config_partitions(config_meta, owner_client_id)
        desired_keys = {(partition.kind, partition.name) for partition in desired}
        current_by_key = {(p.kind, p.name): p for p in current_partitions}
        added: list[str] = []
        deactivated: list[str] = []
        audits: list[InitialConfigAudit] = []
        try:
            for partition in current_partitions:
                if (partition.kind, partition.name) not in desired_keys:
                    if partition.is_active:
                        deactivated.append(partition.name)
                    partition.is_active = False
                    partition.is_root = False

            active_partitions: list[DevicePartition] = []
            for wanted in desired:
                current = current_by_key.get((wanted.kind, wanted.name))
                if current is None:
                    wanted.device = device
                    self.db.add(wanted)
                    added.append(wanted.name)
                    active_partitions.append(wanted)
                    continue
                if not current.is_active:
                    added.append(current.name)
                current.is_active = True
                current.is_root = wanted.is_root
                current.client_id = current.client_id or owner_client_id
                active_partitions.append(current)

            device.serial_number = resolved_serial
            version = self._clean_version(config_meta.firmware_version)
            if version != self._clean_version(device.os_version):
                device.api_capabilities = self._resolve_api_capabilities(version, device.device_type)
            device.os_version = version
            device.has_partitions_enabled = config_meta.vdom_enabled
            await self.db.flush()
            await self._sync_config_interfaces(device, config_meta)

            if self.config_auditor is not None:
                audits = await self.config_auditor.audit_registered_config(
                    file_content=file_content,
                    device_id=device.id,
                    partition_targets=[(p.id, p.name) for p in active_partitions],
                    has_partitions_enabled=device.has_partitions_enabled,
                    executed_by=executed_by,
                )
            await self.db.commit()
        except Exception:
            await self.db.rollback()
            raise
        await self.db.refresh(device)
        await self.db.refresh(device, ["partitions"])

        if self.publisher and metadata:
            event = DomainEvent(
                event_type="device.config_refreshed",
                metadata=metadata,
                payload={
                    "device_id": str(device.id),
                    "serial_number": device.serial_number,
                    "previous_fortios_version": previous_version,
                    "fortios_version": device.os_version,
                    "added_partitions": added,
                    "deactivated_partitions": deactivated,
                    "audit_report_ids": [str(audit.report_id) for audit in audits],
                },
            )
            await self.publisher.publish(
                stream_or_topic=getattr(
                    settings, "SYSTEM_EVENTS_STREAM_NAME", "stream:system_events"
                ),
                event=event,
            )

        return ConfigRefreshResult(
            device=device,
            config_meta=config_meta,
            audits=audits,
            previous_version=previous_version,
            added_partitions=added,
            deactivated_partitions=deactivated,
        )

    async def update_device(
        self,
        device_id: uuid.UUID,
        data: DeviceUpdate,
        metadata: Optional[EventMetadata] = None,
    ) -> Device:
        device = await self.get_by_id_or_fail(device_id)

        requested_host = data.host or device.host
        requested_port = data.port or device.port
        coordinates_changed = (
            requested_host != device.host or requested_port != device.port
        )
        connection_changed = coordinates_changed or data.api_token is not None
        probe_result: Optional[ConnectivityCheckResult] = None

        if data.host and data.host != device.host:
            existing = await self.repo.get_by_host(data.host)
            if existing:
                raise DeviceAlreadyExistsError()

        if connection_changed:
            self._ensure_online_device(device)
            if device.device_type is not DeviceType.FORTIGATE:
                raise DeviceConnectionError(message="La sincronización actual solo admite dispositivos FortiGate.")
            if not device.encrypted_api_token:
                raise DeviceConnectionError(
                    message="No se pueden cambiar las coordenadas sin credenciales activas."
                )
            token = (
                data.api_token
                if data.api_token is not None
                else decrypt_secret(device.encrypted_api_token)
            )
            try:
                probe_result = await self._test_connectivity_status(
                    host=requested_host,
                    port=requested_port,
                    api_token=token,
                )
            except Exception as exc:
                raise DeviceConnectionError(
                    message="No se pudo verificar la identidad del dispositivo en las nuevas coordenadas."
                ) from exc

            if not probe_result.is_reachable:
                raise DeviceConnectionError(
                    message="No se pudo verificar la identidad del dispositivo en las nuevas coordenadas."
                )
            if (
                not device.serial_number
                or not probe_result.serial_number
                or probe_result.serial_number != device.serial_number
            ):
                raise DeviceIdentityMismatchError()

        try:
            if data.host:
                device.host = requested_host
            if data.name:
                device.name = data.name
            if data.port:
                device.port = requested_port
            if data.fortios_version and probe_result is None:
                version = self._clean_version(data.fortios_version)
                if version != self._clean_version(device.os_version):
                    device.api_capabilities = self._resolve_api_capabilities(version, device.device_type)
                device.os_version = version
            if data.has_vdom_enabled is not None:
                device.has_partitions_enabled = data.has_vdom_enabled
            if data.is_active is not None:
                device.is_active = data.is_active
            if data.api_token:
                device.encrypted_api_token = encrypt_secret(data.api_token)

            if "client_id" in data.model_fields_set:
                if data.client_id:
                    await self.clients_api.validate_client_is_active(data.client_id)
                root_partition = await self.repo.get_root_partition(device_id)
                if root_partition is None:
                    root_partition = DevicePartition(
                        device_id=device_id,
                        name="root",
                        kind=PartitionKind.VDOM,
                        is_root=True,
                        is_active=True,
                    )
                    self.db.add(root_partition)
                root_partition.client_id = data.client_id

            if probe_result is not None:
                if not (probe_result.os_version or probe_result.detected_version) and data.fortios_version:
                    probe_result.os_version = data.fortios_version
                self._apply_observed_metadata(device, probe_result)
                await self._sync_observed_interfaces(device, token)
            updated_device = await self.repo.update(device)
            await self.db.commit()
        except Exception:
            await self.db.rollback()
            logger.exception("Device update failed for %s", device_id)
            raise

        if self.publisher and metadata:
            event = DomainEvent(
                event_type="device.updated",
                metadata=metadata,
                payload={"device_id": str(device_id), "name": updated_device.name},
            )
            await self.publisher.publish(
                stream_or_topic=getattr(
                    settings, "SYSTEM_EVENTS_STREAM_NAME", "stream:system_events"
                ),
                event=event,
            )

        return updated_device

    async def get_device_partitions(
        self, device_id: uuid.UUID, active_only: bool = False
    ) -> list[DevicePartition]:
        await self.get_by_id_or_fail(device_id)
        return list(
            await self.repo.list_partitions(device_id, active_only=active_only)
        )

    async def create_partition(
        self, data: DevicePartitionCreate
    ) -> DevicePartition:
        await self.get_by_id_or_fail(data.device_id)
        if data.client_id:
            await self.clients_api.validate_client_is_active(data.client_id)
        existing = await self.repo.get_partition_by_name(
            data.device_id, data.name, data.kind
        )
        if existing:
            raise DeviceAlreadyExistsError(
                message="La partición ya está registrada para este dispositivo."
            )
        partition = DevicePartition(**data.model_dump())
        self.db.add(partition)
        await self.db.commit()
        await self.db.refresh(partition)
        return partition

    async def sync_device_partitions(
        self,
        device_id: uuid.UUID,
        kind: PartitionKind = PartitionKind.VDOM,
    ) -> DevicePartitionSyncResult:
        """Descubre particiones con el endpoint compatible con el tipo solicitado."""
        device = await self.get_by_id_or_fail(device_id)
        if not device.is_active:
            raise DeviceConnectionError(
                message="No se pueden sincronizar particiones de un dispositivo inactivo."
            )
        if kind in (PartitionKind.DEFAULT, PartitionKind.SYSTEM):
            current_root = await self.repo.get_root_partition(device_id)
            is_root = current_root is None or (
                current_root.kind is kind
                and current_root.name.casefold() == kind.value
            )
            discovered = [(kind.value, kind, is_root)]
            created, unchanged = await self.repo.sync_partitions(
                device_id, discovered
            )
            return DevicePartitionSyncResult(
                device_id=device_id,
                kind=kind,
                total_found=1,
                created=created,
                unchanged=unchanged,
            )
        if kind is PartitionKind.ADOM:
            raise DeviceConnectionError(
                message=(
                    "La sincronización automática de particiones 'adom' "
                    "no está disponible para el conector actual."
                )
            )
        self._ensure_online_device(device)
        if not device.encrypted_api_token:
            raise DeviceConnectionError(
                message="El dispositivo no tiene credenciales activas."
            )
        token = decrypt_secret(device.encrypted_api_token)
        is_local = "mock" in device.host.lower() or device.host in (
            "127.0.0.1",
            "localhost",
            "testserver",
        )
        scheme = "http" if is_local and device.port != 12443 else "https"
        url = f"{scheme}://{device.host}:{device.port}/api/v2/cmdb/system/vdom"
        if settings.FORTINET_VERIFY_SSL:
            ssl_context = ssl.create_default_context(
                cafile=getattr(settings, "FORTINET_CA_BUNDLE", None)
            )
        else:
            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE

        try:
            async with httpx.AsyncClient(
                verify=ssl_context, timeout=httpx.Timeout(15.0)
            ) as client:
                response = await client.get(
                    url,
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Accept": "application/json",
                    },
                )
                response.raise_for_status()
                payload = response.json()
                if not isinstance(payload, dict) or not isinstance(
                    payload.get("results"), list
                ):
                    raise DeviceConnectionError(
                        message="La respuesta del dispositivo no contiene una lista de particiones."
                    )
                results = payload["results"]
        except DeviceConnectionError:
            raise
        except (httpx.HTTPError, ValueError) as exc:
            raise DeviceConnectionError(
                message=f"Error al obtener particiones desde el dispositivo: {exc}"
            ) from exc

        discovered = []
        for item in results:
            name = item.get("name") if isinstance(item, dict) else None
            if name:
                discovered.append(
                    (name, PartitionKind.VDOM, name.lower() == "root")
                )
        created, unchanged = await self.repo.sync_partitions(
            device_id, discovered
        )
        return DevicePartitionSyncResult(
            device_id=device_id,
            kind=kind,
            total_found=len(discovered),
            created=created,
            unchanged=unchanged,
        )

    async def delete_device(
        self, device_id: uuid.UUID, metadata: Optional[EventMetadata] = None
    ) -> None:
        device = await self.get_by_id_or_fail(device_id)
        await self.repo.delete(device)
        await self.db.commit()

        if self.publisher and metadata:
            event = DomainEvent(
                event_type="device.deleted",
                metadata=metadata,
                payload={"device_id": str(device_id), "name": device.name},
            )
            await self.publisher.publish(
                stream_or_topic=getattr(
                    settings, "SYSTEM_EVENTS_STREAM_NAME", "stream:system_events"
                ),
                event=event,
            )