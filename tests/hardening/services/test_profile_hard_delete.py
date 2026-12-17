import uuid

import pytest
from fastapi import HTTPException
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.core.rbac.context import AuthenticatedUser
from app.hardening.dependencies import parse_adhoc_rule_ids_form
from app.hardening.models import (
    AuditFinding,
    AuditReport,
    HardeningProfile,
    HardeningRule,
    ProfileType,
)
from app.hardening.repository import HardeningRepository
from app.main import app
from tests.support.factories.hardening_factory import HardeningFactory
from tests.support.factories.user_factory import UserFactory

BASE = "/api/v1/hardening"


@pytest.fixture
def as_manager():
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=uuid.uuid4(),
        email="maint@example.com",
        permissions={"hardening:read", "hardening:manage"},
    )
    yield
    if previous is None:
        app.dependency_overrides.pop(get_current_user, None)
    else:
        app.dependency_overrides[get_current_user] = previous


@pytest.fixture
def as_superuser():
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=uuid.uuid4(),
        email="superadmin@example.com",
        is_superuser=True,
    )
    yield
    if previous is None:
        app.dependency_overrides.pop(get_current_user, None)
    else:
        app.dependency_overrides[get_current_user] = previous


async def _fetch_one(db: AsyncSession, model, object_id):
    result = await db.execute(
        select(model)
        .where(model.id == object_id)
        .execution_options(populate_existing=True)
    )
    return result.scalar_one_or_none()


@pytest.mark.integration
@pytest.mark.anyio
async def test_delete_custom_profile_removes_rules_and_keeps_audit_history(
    async_client: AsyncClient, db_session: AsyncSession, as_manager
):
    profile = await HardeningFactory.create_profile(db_session)
    rule = await HardeningFactory.create_rule(db_session, profile=profile)
    report = await HardeningFactory.create_report(
        db_session,
        profile_id=profile.id,
        profile_snapshot=profile.to_snapshot(),
    )
    finding = await HardeningFactory.create_finding(
        db_session, report=report, rule=rule
    )
    profile_id, rule_id, rule_code = profile.id, rule.id, rule.code
    profile_name = profile.name

    response = await async_client.delete(f"{BASE}/profiles/{profile_id}")

    assert response.status_code == 204, response.text
    assert await _fetch_one(db_session, HardeningProfile, profile_id) is None
    assert await _fetch_one(db_session, HardeningRule, rule_id) is None

    stored_report = await _fetch_one(db_session, AuditReport, report.id)
    assert stored_report is not None
    assert stored_report.profile_id is None
    assert stored_report.profile_snapshot["name"] == profile_name
    assert stored_report.profile_name == profile_name

    stored_finding = await _fetch_one(db_session, AuditFinding, finding.id)
    assert stored_finding is not None
    assert stored_finding.rule_id is None
    assert stored_finding.rule_code == rule_code

    listed = [
        r
        for r in await HardeningRepository(db_session).get_reports(limit=1000)
        if r["id"] == report.id
    ]
    assert listed[0]["profile_name"] == profile_name


@pytest.mark.integration
@pytest.mark.anyio
async def test_delete_system_profile_is_rejected(
    async_client: AsyncClient, db_session: AsyncSession, as_manager
):
    profile = await HardeningFactory.create_profile(
        db_session, profile_type=ProfileType.SYSTEM
    )
    rule = await HardeningFactory.create_rule(db_session, profile=profile)

    response = await async_client.delete(f"{BASE}/profiles/{profile.id}")

    assert response.status_code == 400, response.text
    assert "SYSTEM_PROFILE_DELETE_FORBIDDEN" in response.text
    assert await _fetch_one(db_session, HardeningProfile, profile.id) is not None
    assert await _fetch_one(db_session, HardeningRule, rule.id) is not None


@pytest.mark.integration
@pytest.mark.anyio
async def test_superuser_can_delete_system_profile(
    async_client: AsyncClient, db_session: AsyncSession, as_superuser
):
    profile = await HardeningFactory.create_profile(
        db_session, profile_type=ProfileType.SYSTEM
    )
    rule = await HardeningFactory.create_rule(db_session, profile=profile)

    response = await async_client.delete(f"{BASE}/profiles/{profile.id}")

    assert response.status_code == 204, response.text
    assert await _fetch_one(db_session, HardeningProfile, profile.id) is None
    assert await _fetch_one(db_session, HardeningRule, rule.id) is None


@pytest.mark.integration
@pytest.mark.anyio
async def test_delete_unknown_profile_returns_404(
    async_client: AsyncClient, as_manager
):
    response = await async_client.delete(f"{BASE}/profiles/{uuid.uuid4()}")

    assert response.status_code == 404, response.text


def _import_payload(token: str, rule_code: str) -> dict:
    return {
        "name": f"Imported {token}",
        "code": f"IMPORT_{token}",
        "standard": "INTERNAL",
        "target_platform": "fortigate",
        "category": "custom",
        "rules": [
            {
                "rule_id": rule_code,
                "title": "Limit the administrator timeout",
                "severity": "HIGH",
                "scope": "GLOBAL",
                "target_endpoint": "/system/global",
                "condition": {
                    "type": "single_record",
                    "target_path": "results",
                    "checks": [
                        {"field": "admintimeout", "operator": "lte", "expected": 10}
                    ],
                },
                "category": "administration",
            }
        ],
    }


@pytest.mark.integration
@pytest.mark.anyio
async def test_import_assigns_new_uuids_even_when_rule_codes_repeat(
    async_client: AsyncClient, db_session: AsyncSession
):
    actor = await UserFactory.create_user(
        db_session,
        email=f"hardening-reimport-{uuid.uuid4().hex[:8]}@example.com",
        with_credentials=False,
    )
    previous = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id=actor.id,
        email=actor.email,
        permissions={"hardening:read", "hardening:manage"},
    )
    try:
        await _assert_imports_get_fresh_uuids(async_client)
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_current_user, None)
        else:
            app.dependency_overrides[get_current_user] = previous


async def _assert_imports_get_fresh_uuids(async_client: AsyncClient) -> None:
    rule_code = f"SHARED-{uuid.uuid4().hex[:8]}"
    first = await async_client.post(
        f"{BASE}/profiles/import",
        json=_import_payload(uuid.uuid4().hex[:8], rule_code),
    )
    second = await async_client.post(
        f"{BASE}/profiles/import",
        json=_import_payload(uuid.uuid4().hex[:8], rule_code),
    )

    assert first.status_code == 201, first.text
    assert second.status_code == 201, second.text
    first_body, second_body = first.json(), second.json()
    assert first_body["id"] != second_body["id"]

    first_rule, second_rule = first_body["rules"][0], second_body["rules"][0]
    assert first_rule["rule_id"] == second_rule["rule_id"] == rule_code
    assert first_rule["id"] != second_rule["id"]
    assert uuid.UUID(first_rule["id"]) and uuid.UUID(second_rule["id"])
    assert first_rule["profile_id"] == first_body["id"]
    assert second_rule["profile_id"] == second_body["id"]

    # Re-importar tras borrar no colisiona con el registro antiguo
    deleted = await async_client.delete(f"{BASE}/profiles/{first_body['id']}")
    assert deleted.status_code == 204, deleted.text
    reimported = await async_client.post(
        f"{BASE}/profiles/import",
        json={**_import_payload("x", rule_code), "name": first_body["name"],
              "code": first_body["code"]},
    )
    assert reimported.status_code == 201, reimported.text
    assert reimported.json()["id"] != first_body["id"]
    assert reimported.json()["rules"][0]["id"] != first_rule["id"]


def test_adhoc_rule_ids_form_parses_uuids_and_rejects_legacy_codes():
    rule_id = uuid.uuid4()

    assert parse_adhoc_rule_ids_form(f'["{rule_id}"]') == [rule_id]
    assert parse_adhoc_rule_ids_form(None) == []

    with pytest.raises(HTTPException) as exc_info:
        parse_adhoc_rule_ids_form(f"{rule_id},CIS-1.1")

    assert exc_info.value.status_code == 422
    assert exc_info.value.detail["invalid_rule_ids"] == ["CIS-1.1"]
