"""Controlador HTTP REST para Auditoría de Hardening."""

import uuid
import logging
from typing import List, Optional, Tuple

from fastapi import (
    APIRouter,
    Depends,
    Form,
    HTTPException,
    Query,
    Response,
    status,
)

from app.core.rbac.context import AuthenticatedUser
from app.hardening.api import HardeningAPI
from app.hardening.service import HardeningService
from app.hardening.dependencies import (
    get_authorized_partition_ids,
    get_backup_file_content,
    get_backup_upload,
    BackupUpload,
    get_clients_api,
    get_devices_api,
    get_hardening_api,
    get_hardening_service,
    parse_adhoc_rule_ids_form,
    require_hardening_permission,
    resolve_audit_report_response,
    resolve_authorized_backup_device_target,
    resolve_authorized_backup_partition_target,
    resolve_authorized_device_connection,
    resolve_authorized_full_device_targets,
    resolve_authorized_system_profile_targets,
    resolve_authorized_partition_target,
    validate_device_access,
    validate_device_read_access,
    validate_report_access,
)
from app.hardening.exceptions import ReportNotFoundException
from app.hardening.exporters import get_report_exporter
from app.hardening.permissions import HardeningPermission
from app.hardening.schemas import (
    AuditConnectionConfig,
    AuditReportExportRequest,
    AuditReportListResponse,
    AuditReportResponse,
    SystemProfileSnapshotResponse,
    SystemProfileAuditResult,
    BackupAuditResponse,
    DeviceAuditRequest,
    FullDeviceAuditReportResponse,
    FullDeviceAuditRequest,
    HardeningEnabledUpdateRequest,
    HardeningProfileDetailResponse,
    HardeningProfileImportRequest,
    HardeningProfileResponse,
    HardeningProfileUpdateRequest,
    HardeningRuleDetailResponse,
    HardeningRuleImportItem,
    RuleGroupResponse,
    PartitionAuditRequest,
)

router = APIRouter(prefix="/hardening", tags=["Hardening"])
logger = logging.getLogger(__name__)


# --- PERFILES ---

@router.get(
    "/profiles",
    response_model=List[HardeningProfileResponse],
    status_code=status.HTTP_200_OK,
)
async def list_profiles(
    standard: Optional[str] = Query(
        None, description="Filtrar por estándar (ej. CIS, FORTINET_BP)"
    ),
    enabled_only: bool = Query(
        False, description="Solo perfiles habilitados (siempre activo sin permiso de gestión)"
    ),
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.READ)
    ),
    service=Depends(get_hardening_service),
):
    can_manage = current_user.is_superuser or (
        HardeningPermission.MANAGE.value in current_user.permissions
    )
    return await service.list_profiles(
        standard=standard, enabled_only=enabled_only or not can_manage
    )


@router.patch(
    "/profiles/{profile_id}/enabled",
    response_model=HardeningProfileDetailResponse,
    summary="Habilitar o deshabilitar un perfil",
)
async def set_profile_enabled(
    profile_id: uuid.UUID,
    payload: HardeningEnabledUpdateRequest,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.MANAGE)
    ),
    service=Depends(get_hardening_service),
):
    return await service.set_profile_enabled(profile_id, payload.is_enabled)


@router.patch(
    "/rules/{rule_id}/enabled",
    response_model=HardeningRuleDetailResponse,
    summary="Habilitar o deshabilitar una regla",
)
async def set_rule_enabled(
    rule_id: uuid.UUID,
    payload: HardeningEnabledUpdateRequest,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.MANAGE)
    ),
    service=Depends(get_hardening_service),
):
    return await service.set_rule_enabled(rule_id, payload.is_enabled)


@router.post(
    "/profiles/import",
    response_model=HardeningProfileDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Importar perfil y reglas desde JSON",
)
async def import_profile(
    payload: HardeningProfileImportRequest,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.MANAGE)
    ),
    service=Depends(get_hardening_service),
):
    return await service.import_profile_from_payload(payload, created_by=current_user.id)


@router.get(
    "/profiles/{profile_id}/detail",
    response_model=HardeningProfileDetailResponse,
    status_code=status.HTTP_200_OK,
)
async def get_profile_detail(
    profile_id: uuid.UUID,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.READ)
    ),
    service=Depends(get_hardening_service),
):
    return await service.get_profile_detail(profile_id)


@router.get(
    "/profiles/{profile_id}/export",
    response_model=HardeningProfileImportRequest,
    status_code=status.HTTP_200_OK,
    summary="Exportar perfil como JSON reimportable",
)
async def export_profile(
    profile_id: uuid.UUID,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.MANAGE)
    ),
    service=Depends(get_hardening_service),
):
    exported = await service.export_profile(profile_id)
    return Response(
        content=exported.model_dump_json(indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{exported.code}.json"'},
    )


@router.put(
    "/profiles/{profile_id}",
    response_model=HardeningProfileDetailResponse,
    status_code=status.HTTP_200_OK,
)
async def update_profile(
    profile_id: uuid.UUID,
    payload: HardeningProfileUpdateRequest,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.MANAGE)
    ),
    service=Depends(get_hardening_service),
):
    return await service.update_profile(profile_id, payload)


@router.delete(
    "/profiles/{profile_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_profile(
    profile_id: uuid.UUID,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.MANAGE)
    ),
    service=Depends(get_hardening_service),
):
    await service.delete_profile(
        profile_id,
        allow_system_profile=current_user.is_superuser,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/profiles/{profile_id}/rules/import",
    response_model=HardeningRuleDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Importar una regla individual a un perfil desde JSON",
)
async def import_rule(
    profile_id: uuid.UUID,
    payload: HardeningRuleImportItem,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.MANAGE)
    ),
    service=Depends(get_hardening_service),
):
    return await service.import_rule(profile_id, payload)


@router.get(
    "/rules/{rule_id}/detail",
    response_model=HardeningRuleDetailResponse,
    status_code=status.HTTP_200_OK,
)
async def get_rule_detail(
    rule_id: uuid.UUID,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.MANAGE)
    ),
    service=Depends(get_hardening_service),
):
    return await service.get_rule_detail(rule_id)


@router.get(
    "/rules/{rule_id}/export",
    status_code=status.HTTP_200_OK,
    summary="Exportar una regla como JSON",
)
async def export_rule(
    rule_id: uuid.UUID,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.MANAGE)
    ),
    service=Depends(get_hardening_service),
):
    rule = await service.export_rule(rule_id)
    return Response(
        content=rule.model_dump_json(indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{rule.rule_id}.json"'},
    )


@router.put(
    "/rules/{rule_id}",
    response_model=HardeningRuleDetailResponse,
    status_code=status.HTTP_200_OK,
)
async def update_rule(
    rule_id: uuid.UUID,
    payload: HardeningRuleImportItem,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.MANAGE)
    ),
    service=Depends(get_hardening_service),
):
    return await service.update_rule(rule_id, payload)


@router.delete(
    "/rules/{rule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_rule(
    rule_id: uuid.UUID,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.MANAGE)
    ),
    service=Depends(get_hardening_service),
):
    await service.delete_rule(rule_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/profiles/{profile_id}",
    response_model=HardeningProfileResponse,
    status_code=status.HTTP_200_OK,
)
async def get_profile_by_id(
    profile_id: uuid.UUID,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.READ)
    ),
    service=Depends(get_hardening_service),
):
    profile = await service.get_profile_by_id(profile_id)
    if not profile:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Perfil de hardening no encontrado.",
        )
    return profile


# --- AUDITORÍA EN VIVO (ENDPOINTS DEDICADOS) ---

@router.post(
    "/audit/device",
    response_model=AuditReportResponse,
    status_code=status.HTTP_200_OK,
    summary="Auditoría Global del Chasis Físico (volátil, sin historial)",
)
async def run_device_audit(
    payload: DeviceAuditRequest,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.EXECUTE)
    ),
    connection_config: AuditConnectionConfig = Depends(resolve_authorized_device_connection),
    service=Depends(get_hardening_service),
):
    """Audita exclusivamente el Sistema Maestro / Chasis físico (Scope GLOBAL) sin persistir."""
    return await service.execute_device_audit(
        device_id=payload.device_id,
        execution_type=payload.execution_type,
        connection_config=connection_config,
        profile_id=payload.profile_id,
        adhoc_rule_ids=payload.adhoc_rule_ids,
        standard=payload.standard,
        executed_by=current_user.id,
        raw_config=payload.raw_config,
    )


@router.post(
    "/audit/device/full",
    response_model=FullDeviceAuditReportResponse,
    status_code=status.HTTP_200_OK,
    summary="Auditoría Integral en Vivo (Chasis Global + Todas las Particiones VDOM), volátil",
)
async def run_full_device_audit(
    payload: FullDeviceAuditRequest,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.EXECUTE)
    ),
    target_data: Tuple[AuditConnectionConfig, List[Tuple[uuid.UUID, str]]] = Depends(
        resolve_authorized_full_device_targets
    ),
    service=Depends(get_hardening_service),
):
    """
    Ejecuta la auditoría integral del dispositivo en vivo:
    1. Audita el plano de administración/hardware (GLOBAL).
    2. Audita cada partición VDOM activa y autorizada.
    3. Consolida métricas y hallazgos en un informe maestro en memoria (no genera historial).
    """
    connection_config, partition_targets = target_data

    return await service.execute_full_device_audit(
        device_id=payload.device_id,
        execution_type=payload.execution_type,
        connection_config=connection_config,
        partition_targets=partition_targets,
        profile_id=payload.profile_id,
        adhoc_rule_ids=payload.adhoc_rule_ids,
        standard=payload.standard,
        executed_by=current_user.id,
    )


@router.post(
    "/audit/partition",
    response_model=AuditReportResponse,
    status_code=status.HTTP_200_OK,
    summary="Auditoría de partición de dispositivo (volátil, sin historial)",
)
@router.post(
    "/audit/vdom",
    response_model=AuditReportResponse,
    status_code=status.HTTP_200_OK,
    include_in_schema=False,
)
async def run_partition_audit(
    payload: PartitionAuditRequest,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.EXECUTE)
    ),
    target_data: Tuple[AuditConnectionConfig, uuid.UUID, str] = Depends(resolve_authorized_partition_target),
    service=Depends(get_hardening_service),
):
    """Audita exclusivamente una partición lógica sin persistir."""
    connection_config, parent_device_id, partition_name = target_data

    report = await service.execute_partition_audit(
        partition_id=payload.partition_id,
        execution_type=payload.execution_type,
        connection_config=connection_config,
        parent_device_id=parent_device_id,
        partition_name=partition_name,
        profile_id=payload.profile_id,
        adhoc_rule_ids=payload.adhoc_rule_ids,
        standard=payload.standard,
        executed_by=current_user.id,
        raw_config=payload.raw_config,
    )
    response = AuditReportResponse.model_validate(report)
    response.partition_name = partition_name
    return response


# --- AUDITORÍA OFFLINE ---

@router.post(
    "/audit/backup",
    response_model=BackupAuditResponse,
    status_code=status.HTTP_200_OK,
    summary="Auditoría Offline de Archivo de Backup",
)
async def audit_backup_file(
    file_content: str = Depends(get_backup_file_content),
    profile_id: Optional[uuid.UUID] = Form(None, description="UUID del perfil a evaluar (opcional)"),
    standard: str = Form("CIS", description="Estándar a evaluar (ej. CIS, FORTINET_BP)"),
    vdom: Optional[str] = Form(None, description="Nombre de la VDOM a auditar (por defecto root)"),
    is_global: bool = Form(False, description="Indica si se audita el ámbito Global maestro"),
    adhoc_rule_ids: List[uuid.UUID] = Depends(parse_adhoc_rule_ids_form),
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.EXECUTE)
    ),
    service=Depends(get_hardening_service),
):
    """Analiza un archivo de backup en memoria (monolítico o particiones Multi-VDOM completas)."""
    return await service.evaluate_backup_file(
        file_content=file_content,
        profile_id=profile_id,
        standard=standard,
        target_vdom=vdom,
        adhoc_rule_ids=adhoc_rule_ids,
        is_global=is_global,
    )


@router.post(
    "/audit/backup/device",
    response_model=FullDeviceAuditReportResponse,
    status_code=status.HTTP_200_OK,
    summary="Auditoría integral volátil de un dispositivo a partir de su backup .conf",
)
async def run_device_backup_audit(
    upload: BackupUpload = Depends(get_backup_upload),
    target=Depends(resolve_authorized_backup_device_target),
    profile_id: Optional[uuid.UUID] = Form(None, description="UUID del perfil a evaluar (opcional)"),
    standard: str = Form("CIS", description="Estándar a evaluar (ej. CIS, FORTINET_BP)"),
    adhoc_rule_ids: List[uuid.UUID] = Depends(parse_adhoc_rule_ids_form),
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.EXECUTE)
    ),
    service=Depends(get_hardening_service),
):
    """Evalúa chasis y VDOMs del archivo en un reporte maestro en memoria (sin historial)."""
    return await service.execute_device_backup_audit(
        file_content=upload.content,
        device_id=target.device_id,
        partition_targets=target.partitions,
        has_partitions_enabled=target.has_partitions_enabled,
        profile_id=profile_id,
        standard=standard,
        adhoc_rule_ids=adhoc_rule_ids,
        executed_by=current_user.id,
        expected_serial=target.serial_number,
        filename=upload.filename,
    )


@router.post(
    "/audit/backup/partition",
    response_model=AuditReportResponse,
    status_code=status.HTTP_200_OK,
    summary="Auditoría volátil de una partición a partir del backup .conf",
)
async def run_partition_backup_audit(
    upload: BackupUpload = Depends(get_backup_upload),
    target: Tuple[uuid.UUID, uuid.UUID, str, Optional[str]] = Depends(
        resolve_authorized_backup_partition_target
    ),
    profile_id: Optional[uuid.UUID] = Form(None, description="UUID del perfil a evaluar (opcional)"),
    standard: str = Form("CIS", description="Estándar a evaluar (ej. CIS, FORTINET_BP)"),
    adhoc_rule_ids: List[uuid.UUID] = Depends(parse_adhoc_rule_ids_form),
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.EXECUTE)
    ),
    service=Depends(get_hardening_service),
):
    device_id, partition_id, partition_name, device_serial = target
    report = await service.execute_partition_backup_audit(
        file_content=upload.content,
        device_id=device_id,
        partition_id=partition_id,
        partition_name=partition_name,
        profile_id=profile_id,
        standard=standard,
        adhoc_rule_ids=adhoc_rule_ids,
        executed_by=current_user.id,
        expected_serial=device_serial,
        filename=upload.filename,
    )
    response = AuditReportResponse.model_validate(report)
    response.partition_name = partition_name
    return response


# --- REPORTES Y REGLAS ---

@router.get(
    "/reports",
    response_model=List[AuditReportListResponse],
    status_code=status.HTTP_200_OK,
)
async def list_audit_reports(
    device_id: Optional[uuid.UUID] = Query(None, description="Filtrar por ID de dispositivo"),
    partition_id: Optional[uuid.UUID] = Query(None, description="Filtrar por ID de partición"),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.READ)
    ),
    allowed_partition_ids: Optional[List[uuid.UUID]] = Depends(get_authorized_partition_ids),
    service=Depends(get_hardening_service),
    devices_api=Depends(get_devices_api),
):
    """Lista reportes aplicando multitenancy según los clientes asignados al usuario."""
    reports = await service.list_reports(
        device_id=device_id,
        partition_id=partition_id,
        limit=limit,
        offset=offset,
        allowed_partition_ids=allowed_partition_ids,
    )
    responses = [AuditReportListResponse.model_validate(report) for report in reports]
    partition_ids = list({
        report.partition_id for report in responses if report.partition_id is not None
    })
    names = await devices_api.get_partition_names(partition_ids)
    for response in responses:
        if response.partition_id is not None:
            response.partition_name = names.get(response.partition_id)
    return responses


@router.get(
    "/reports/{report_id}",
    response_model=AuditReportResponse,
    status_code=status.HTTP_200_OK,
)
async def get_audit_report_by_id(
    report: AuditReportResponse = Depends(resolve_audit_report_response),
):
    """Retorna un reporte garantizando que el usuario tenga acceso asignado."""
    return report


@router.get(
    "/devices/{device_id}/snapshot/latest",
    response_model=AuditReportResponse,
    status_code=status.HTTP_200_OK,
    summary="Último snapshot de hardening guardado del dispositivo",
)
async def get_latest_device_snapshot(
    device_id: uuid.UUID = Depends(validate_device_read_access),
    hardening_api: HardeningAPI = Depends(get_hardening_api),
):
    """Retorna solo el snapshot persistido más reciente; no ejecuta auditorías ni fallback."""
    snapshot = await hardening_api.get_latest_snapshot(device_id)
    if snapshot is None:
        raise ReportNotFoundException(device_id=str(device_id))
    return snapshot


@router.get(
    "/devices/{device_id}/snapshots/system",
    response_model=List[SystemProfileSnapshotResponse],
    summary="Último snapshot por perfil del sistema habilitado",
)
async def get_device_system_snapshots(
    device_id: uuid.UUID = Depends(validate_device_read_access),
    hardening_api: HardeningAPI = Depends(get_hardening_api),
):
    """Consulta resultados guardados por perfil; nunca ejecuta auditorías."""
    return await hardening_api.get_system_profile_snapshots(device_id)


@router.post(
    "/devices/{device_id}/snapshots/system",
    response_model=List[SystemProfileAuditResult],
    status_code=status.HTTP_201_CREATED,
    summary="Actualizar snapshots en vivo con los perfiles del sistema habilitados",
)
async def refresh_device_system_snapshots(
    device_id: uuid.UUID,
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.EXECUTE)
    ),
    target_data: Tuple[AuditConnectionConfig, List[Tuple[uuid.UUID, str]]] = Depends(
        resolve_authorized_system_profile_targets
    ),
    service: HardeningService = Depends(get_hardening_service),
):
    connection_config, partition_targets = target_data
    try:
        results = await service.execute_system_profiles_live_audit(
            device_id=device_id,
            connection_config=connection_config,
            partition_targets=partition_targets,
            executed_by=current_user.id,
        )
        await service.repository.commit()
    except Exception:
        await service.repository.rollback()
        logger.exception("Error actualizando snapshots del dispositivo %s", device_id)
        raise
    return results


@router.get(
    "/rules",
    response_model=List[RuleGroupResponse],
    status_code=status.HTTP_200_OK,
)
async def list_available_rules(
    standard: Optional[str] = Query(None, description="Filtrar por estándar (ej. CIS, FORTINET_BP)"),
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.READ)
    ),
    service=Depends(get_hardening_service),
):
    return await service.get_available_rules_catalog(standard=standard)


@router.get(
    "/reports/{report_id}/export",
    status_code=status.HTTP_200_OK,
    summary="Exportar Reporte de Auditoría",
)
async def export_audit_report(
    report=Depends(validate_report_access),
    format: str = Query(
        "pdf",
        pattern="^(pdf|docx)$",
        description="Formato del reporte (pdf o docx)",
    ),
):
    """Exporta un reporte de auditoría delegando formato y headers a la factoría."""
    exporter = get_report_exporter(format)
    file_bytes = exporter.export(report)
    filename = exporter.build_filename(str(report.id))

    return Response(
        content=file_bytes,
        media_type=exporter.content_type,
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.post(
    "/reports/export",
    status_code=status.HTTP_200_OK,
    summary="Exportar Evaluación Consolidada",
)
async def export_audit_report_data(
    payload: AuditReportExportRequest,
    format: str = Query(
        "pdf",
        pattern="^(pdf|docx)$",
        description="Formato del reporte (pdf o docx)",
    ),
    current_user: AuthenticatedUser = Depends(
        require_hardening_permission(HardeningPermission.READ)
    ),
    devices_api=Depends(get_devices_api),
    clients_api=Depends(get_clients_api),
):
    """Exporta snapshots consolidados y auditorías offline tras validar acceso al dispositivo."""
    if payload.device_id:
        await validate_device_access(
            device_id=payload.device_id,
            current_user=current_user,
            devices_api=devices_api,
            clients_api=clients_api,
        )

    exporter = get_report_exporter(format)
    file_bytes = exporter.export(payload)
    filename = exporter.build_filename(payload.id)

    return Response(
        content=file_bytes,
        media_type=exporter.content_type,
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )