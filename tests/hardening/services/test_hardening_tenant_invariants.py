import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.clients.api import ClientsAPI
from app.core.rbac.context import AuthenticatedUser
from app.devices.api import DevicesAPI
from app.hardening.dependencies import (
    get_clients_api,
    get_devices_api,
    get_hardening_service,
)
from app.hardening.models import AuditReport, ExecutionType
from app.main import app
from tests.support.factories.client_factory import ClientFactory
from tests.support.factories.device_factory import DeviceFactory
from tests.support.factories.user_factory import UserFactory
from tests.support.factories.vdom_factory import VDOMFactory


@pytest.mark.anyio
async def test_reports_are_limited_to_the_technicians_assigned_clients(
    async_client: AsyncClient,
    db_session: AsyncSession,
):
    technician = await UserFactory.create_user(
        db_session, email=f"report-reader-{uuid.uuid4().hex}@example.com"
    )
    assigned_client = await ClientFactory.create(
        db_session,
        name="Assigned hardening client",
        technicians=[technician],
    )
    other_client = await ClientFactory.create(
        db_session, name="Other hardening client"
    )
    assigned_device = await DeviceFactory.create(db_session)
    other_device = await DeviceFactory.create(db_session)
    assigned_vdom = await VDOMFactory.create(
        db_session,
        device_id=assigned_device.id,
        client_id=assigned_client.id,
        name="assigned-report-vdom",
    )
    other_vdom = await VDOMFactory.create(
        db_session,
        device_id=other_device.id,
        client_id=other_client.id,
        name="other-report-vdom",
    )
    assigned_report = AuditReport(
        device_id=assigned_device.id,
        partition_id=assigned_vdom.id,
        executed_by=technician.id,
        execution_type=ExecutionType.CUSTOM_ADHOC,
        score=100.0,
    )
    other_report = AuditReport(
        device_id=other_device.id,
        partition_id=other_vdom.id,
        executed_by=technician.id,
        execution_type=ExecutionType.CUSTOM_ADHOC,
        score=0.0,
    )
    db_session.add_all([assigned_report, other_report])
    await db_session.flush()

    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=technician.id,
        email=technician.email,
        permissions={"hardening:read"},
    )
    try:
        listing = await async_client.get("/api/v1/hardening/reports")
        assigned_vdom.is_active = False
        await db_session.flush()
        authorized_detail = await async_client.get(
            f"/api/v1/hardening/reports/{assigned_report.id}"
        )
        unauthorized_detail = await async_client.get(
            f"/api/v1/hardening/reports/{other_report.id}"
        )
        unauthorized_export = await async_client.get(
            f"/api/v1/hardening/reports/{other_report.id}/export"
        )
    finally:
        app.dependency_overrides.pop(get_current_user, None)

    assert listing.status_code == 200
    assert [report["id"] for report in listing.json()] == [str(assigned_report.id)]
    assert listing.json()[0]["partition_name"] == assigned_vdom.name
    assert authorized_detail.status_code == 200
    assert authorized_detail.json()["partition_name"] == assigned_vdom.name
    assert unauthorized_detail.status_code in (403, 404)
    assert unauthorized_export.status_code in (403, 404)
