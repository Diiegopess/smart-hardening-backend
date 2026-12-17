"""Fachada Pública del Módulo Hardening para consumo Inter-Módulos."""

from typing import Any, Dict, List, Optional, Tuple
from uuid import UUID
from sqlalchemy.ext.asyncio import AsyncSession

from app.devices.api import DevicesAPI
from app.devices.models import PartitionKind
from app.devices.schemas import DiscoveredDeviceInterface
from app.hardening.models import ExecutionType
from app.hardening.repository import HardeningRepository
from app.hardening.exceptions import ProfileNotFoundException
from app.hardening.parsers.fortios_conf_parser import BackupMetadata, FortiOSConfParser
from app.hardening.schemas import (
    AuditConnectionConfig,
    AuditReportResponse,
    BackupFileInspection,
    HardeningProfileDetailResponse,
    SystemProfileAuditResult,
    SystemProfileSnapshotResponse,
)
from app.hardening.service import HardeningService
from app.infrastructure.integrations.base import BaseConfigFetcher
from app.infrastructure.integrations.factory import DeviceFetcherFactory
from app.infrastructure.integrations.fortinet.normalizers.network_normalizer import FortinetNetworkNormalizer


class HardeningAPI:
    """API Pública de Hardening expuesta para otros bounded contexts (Devices, Activity, etc.)."""

    def __init__(
        self,
        session: AsyncSession,
        service: Optional[HardeningService] = None,
        fetcher: Optional[BaseConfigFetcher] = None,
    ):
        self.session = session
        if service:
            self._service = service
        else:
            repo = HardeningRepository(session=session)
            self._service = HardeningService(
                repository=repo,
                fetcher=fetcher or DeviceFetcherFactory.get_fetcher(device_type="fortinet"),
            )

    @staticmethod
    def _parse_execution_type(execution_type: str) -> ExecutionType:
        normalized = execution_type.strip().upper()
        mapping = {
            "PROFILE": ExecutionType.ASSIGNED_PROFILE,
            "ASSIGNED_PROFILE": ExecutionType.ASSIGNED_PROFILE,
            "ADHOC": ExecutionType.CUSTOM_ADHOC,
            "CUSTOM_ADHOC": ExecutionType.CUSTOM_ADHOC,
            "FULL": ExecutionType.FULL_STANDARD,
            "FULL_STANDARD": ExecutionType.FULL_STANDARD,
        }
        exec_enum = mapping.get(normalized)
        if not exec_enum:
            raise ValueError(
                f"Tipo de ejecución '{execution_type}' no soportado. Válidos: {list(mapping.keys())}"
            )
        return exec_enum

    async def execute_device_audit(
        self,
        device_id: UUID,
        execution_type: str = "FULL_STANDARD",
        profile_id: Optional[UUID] = None,
        adhoc_rule_ids: Optional[List[UUID]] = None,
        standard: Optional[str] = "CIS",
        executed_by: Optional[UUID] = None,
        is_superuser: bool = False,
        raw_config: Optional[Any] = None,
    ) -> AuditReportResponse:
        """
        Ejecuta la auditoría del chasis/sistema global del dispositivo.
        Retorna un DTO Pydantic inmutable y seguro para el consumidor externo.
        """
        exec_enum = self._parse_execution_type(execution_type)

        report = await self._service.execute_device_audit(
            device_id=device_id,
            execution_type=exec_enum,
            profile_id=profile_id,
            adhoc_rule_ids=adhoc_rule_ids,
            standard=standard,
            executed_by=executed_by,
            is_superuser=is_superuser,
            raw_config=raw_config,
        )
        return AuditReportResponse.model_validate(report)

    async def execute_partition_audit(
        self,
        partition_id: UUID,
        execution_type: str = "FULL_STANDARD",
        profile_id: Optional[UUID] = None,
        adhoc_rule_ids: Optional[List[UUID]] = None,
        standard: Optional[str] = "CIS",
        executed_by: Optional[UUID] = None,
        is_superuser: bool = False,
        raw_config: Optional[Any] = None,
    ) -> AuditReportResponse:
        """
        Ejecuta la auditoría de una partición específica.
        Retorna un DTO Pydantic inmutable.
        """
        exec_enum = self._parse_execution_type(execution_type)

        report = await self._service.execute_partition_audit(
            partition_id=partition_id,
            execution_type=exec_enum,
            profile_id=profile_id,
            adhoc_rule_ids=adhoc_rule_ids,
            standard=standard,
            executed_by=executed_by,
            is_superuser=is_superuser,
            raw_config=raw_config,
        )
        return AuditReportResponse.model_validate(report)

    async def get_report_by_id(self, report_id: UUID) -> Optional[AuditReportResponse]:
        """Consulta un reporte por ID retornando el DTO correspondiente."""
        report = await self._service.get_report_by_id(report_id)
        if not report:
            return None
        return AuditReportResponse.model_validate(report)

    async def get_latest_snapshot(self, device_id: UUID) -> Optional[AuditReportResponse]:
        """Último snapshot persistido del dispositivo sin ejecutar auditorías; None si no existe."""
        return await self._service.get_latest_device_snapshot(device_id)

    async def get_system_profile_snapshots(
        self, device_id: UUID
    ) -> List[SystemProfileSnapshotResponse]:
        return await self._service.get_system_profile_snapshots(device_id)

    async def audit_registered_device(
        self, device_id: UUID, executed_by: Optional[UUID] = None
    ) -> UUID:
        """Guarda un snapshot por perfil del sistema sin commit; retorna el último ID."""
        devices_api = DevicesAPI(self.session)
        connection = await devices_api.get_connection_data(
            device_id, allow_inactive=True
        )
        if connection is None:
            raise ValueError(f"No hay conexión activa para auditar el dispositivo {device_id}.")

        partitions = await devices_api.get_device_partitions(
            device_id, active_only=True, kind=PartitionKind.VDOM
        )
        connection_config = AuditConnectionConfig(
            host=connection.host,
            port=connection.port,
            token=connection.decrypted_token,
            fortios_version=connection.fortios_version,
            serial_number=connection.serial_number,
            vdom="global",
            is_global=True,
            has_vdom_enabled=connection.has_vdom_enabled,
            has_disk=connection.has_disk,
            max_vdoms=connection.max_vdoms,
            has_dedicated_mgmt=connection.has_dedicated_mgmt,
            hardware_model=connection.hardware_model,
            api_capabilities=connection.api_capabilities,
            interfaces=connection.interfaces,
        )
        reports = await self._service.execute_system_profiles_live_audit(
            device_id=device_id,
            connection_config=connection_config,
            partition_targets=[(partition.id, partition.name) for partition in partitions],
            executed_by=executed_by,
        )
        return reports[-1]["report_id"]

    async def audit_backup_with_system_profiles(
        self,
        file_content: str,
        device_id: UUID,
        partition_targets: List[Tuple[UUID, str]],
        has_partitions_enabled: bool,
        executed_by: Optional[UUID] = None,
    ) -> List[SystemProfileAuditResult]:
        """
        Persiste un snapshot por cada perfil del sistema habilitado a partir del backup .conf.
        No hace commit: la transacción la gestiona el dominio consumidor.
        """
        results = await self._service.execute_system_profiles_backup_audit(
            file_content=file_content,
            device_id=device_id,
            partition_targets=partition_targets,
            has_partitions_enabled=has_partitions_enabled,
            executed_by=executed_by,
        )
        return [SystemProfileAuditResult.model_validate(item) for item in results]

    async def get_profile_detail(self, profile_id: UUID) -> Optional[HardeningProfileDetailResponse]:
        """Consulta un perfil con sus reglas; None si no existe."""
        try:
            return await self._service.get_profile_detail(profile_id)
        except ProfileNotFoundException:
            return None

    async def profile_exists(self, profile_id: UUID) -> bool:
        """Verifica si existe un perfil de hardening."""
        return await self.get_profile_detail(profile_id) is not None

    @staticmethod
    def inspect_backup_file(
        file_content: str, filename: Optional[str] = None
    ) -> BackupFileInspection:
        """Extrae modelo, firmware, serial, hostname y VDOMs de un backup .conf sin evaluar reglas."""
        parser = FortiOSConfParser()
        has_header = parser.has_config_header(file_content)
        if not has_header:
            # Sin encabezado FortiOS no se interpreta su estructura; el consumidor lo rechaza.
            return BackupFileInspection(has_config_header=False, model=BackupMetadata().model)
        metadata = parser.inspect_metadata(file_content)
        vdom_names = parser.inspect_vdom_names(file_content, metadata=metadata)
        return BackupFileInspection(
            has_config_header=has_header,
            model=metadata.model,
            firmware_version=metadata.version if has_header else None,
            build=metadata.build,
            hostname=parser.inspect_hostname(file_content),
            serial_number=parser.inspect_serial_number(file_content, filename),
            vdom_enabled=bool(
                metadata.vdom_enabled or metadata.is_chassis_full or metadata.vd_name
            ),
            vdom_names=vdom_names,
            interfaces=[
                DiscoveredDeviceInterface.model_validate(interface.model_dump())
                for interface in FortinetNetworkNormalizer().normalize_interfaces(
                    parser.inspect_interfaces(file_content)
                )
            ],
        )
