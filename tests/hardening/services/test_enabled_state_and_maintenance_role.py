import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth.dependencies import get_current_user
from app.core.rbac.context import AuthenticatedUser
from app.hardening.exceptions import InvalidExecutionPayloadException
from app.hardening.models import (
    ExecutionType,
    HardeningProfile,
    HardeningRule,
    RuleScope,
    RuleSeverity,
)
from app.hardening.services.rule_resolver import HardeningRuleResolver
from app.main import app
from app.users.models import Role
from app.users.seeder import _seed_rbac
from tests.support.factories.hardening_factory import HardeningFactory
from tests.support.factories.user_factory import UserFactory


def _as_user(
    permissions: set[str], user_id: uuid.UUID | None = None
) -> AuthenticatedUser:
    return AuthenticatedUser(
        id=user_id or uuid.uuid4(),
        email="maint@example.com",
        permissions=permissions,
    )


@pytest.fixture
def act_as():
    previous = app.dependency_overrides.get(get_current_user)

    def _set(
        permissions: set[str], user_id: uuid.UUID | None = None
    ) -> None:
        app.dependency_overrides[get_current_user] = lambda: _as_user(
            permissions, user_id
        )

    yield _set
    if previous is None:
        app.dependency_overrides.pop(get_current_user, None)
    else:
        app.dependency_overrides[get_current_user] = previous


@pytest.mark.integration
@pytest.mark.anyio
async def test_seed_assigns_profile_and_rule_management_only_to_maintenance(
    db_session: AsyncSession,
):
    await _seed_rbac(db_session)
    result = await db_session.execute(
        select(Role).options(selectinload(Role.permissions))
    )
    permissions = {
        role.name: {p.code for p in role.permissions} for role in result.scalars()
    }

    assert {"hardening:read", "hardening:write", "hardening:manage"} <= permissions[
        "MANTENIMIENTO"
    ]
    assert "hardening:execute" not in permissions["MANTENIMIENTO"]
    assert "hardening:manage" not in permissions["ADMIN"]
    assert "hardening:write" not in permissions["ADMIN"]
    assert "hardening:manage" not in permissions["TECHNICIAN"]
    assert "hardening:manage" in permissions["SUPERADMINISTRADOR"]


@pytest.mark.integration
@pytest.mark.anyio
async def test_toggle_profile_and_rule_enabled_state_via_api(
    async_client: AsyncClient, db_session: AsyncSession, act_as
):
    rule = HardeningFactory.build_rule()
    profile = HardeningFactory.build_profile(rules=[rule])
    db_session.add_all([rule, profile])
    await db_session.flush()

    act_as({"hardening:read", "hardening:manage"})
    base = "/api/v1/hardening"

    resp = await async_client.patch(
        f"{base}/rules/{rule.id}/enabled", json={"is_enabled": False}
    )
    assert resp.status_code == 200
    assert resp.json()["is_enabled"] is False

    resp = await async_client.patch(
        f"{base}/profiles/{profile.id}/enabled", json={"is_enabled": False}
    )
    assert resp.status_code == 200
    assert resp.json()["is_enabled"] is False

    listed = await async_client.get(f"{base}/profiles")
    assert str(profile.id) in {p["id"] for p in listed.json()}

    # Quien solo audita nunca ve perfiles deshabilitados
    act_as({"hardening:read", "hardening:execute"})
    listed = await async_client.get(f"{base}/profiles")
    assert str(profile.id) not in {p["id"] for p in listed.json()}

    # Sin permiso de gestión no se puede cambiar el estado
    resp = await async_client.patch(
        f"{base}/profiles/{profile.id}/enabled", json={"is_enabled": True}
    )
    assert resp.status_code == 403


@pytest.mark.integration
@pytest.mark.anyio
async def test_imported_profile_rules_are_persisted_and_administrable(
    async_client: AsyncClient,
    db_session: AsyncSession,
    act_as,
):
    token = uuid.uuid4().hex[:12]
    actor = await UserFactory.create_user(
        db_session,
        email=f"hardening-import-{token}@example.com",
        with_credentials=False,
    )
    profile_name = f"Imported profile {token}"
    profile_code = f"IMPORT_{token}"
    rule_id = f"IMPORT-{token}"
    condition = {
        "type": "single_record",
        "target_path": "results",
        "checks": [
            {
                "field": "admintimeout",
                "operator": "lte",
                "expected": 10,
            }
        ],
    }
    payload = {
        "name": profile_name,
        "code": profile_code,
        "standard": "INTERNAL",
        "target_platform": "fortigate",
        "category": "custom",
        "rules": [
            {
                "rule_id": rule_id,
                "title": "Limit the administrator timeout",
                "description": "Require a bounded administrator session.",
                "severity": "HIGH",
                "scope": "GLOBAL",
                "target_endpoint": "/system/global",
                "condition": condition,
                "remediation": "set admintimeout 10",
                "rationale": "Reduce unattended administrative sessions.",
                "category": "administration",
                "compatibility": {"platforms": ["fortigate"]},
            }
        ],
    }
    act_as({"hardening:read", "hardening:manage"}, actor.id)
    base = "/api/v1/hardening"

    response = await async_client.post(f"{base}/profiles/import", json=payload)

    assert response.status_code == 201, response.text
    imported = response.json()
    assert imported["name"] == profile_name
    assert imported["is_enabled"] is False
    assert [rule["rule_id"] for rule in imported["rules"]] == [rule_id]

    profile_result = await db_session.execute(
        select(HardeningProfile)
        .options(selectinload(HardeningProfile.rules))
        .where(HardeningProfile.id == imported["id"])
    )
    profile = profile_result.scalar_one()
    rule_result = await db_session.execute(
        select(HardeningRule).where(
            HardeningRule.profile_id == profile.id,
            HardeningRule.code == rule_id,
        )
    )
    rule = rule_result.scalar_one()

    assert profile.created_by == actor.id
    assert profile.rules == [rule]
    assert isinstance(rule.id, uuid.UUID)
    assert imported["rules"][0]["id"] == str(rule.id)
    assert imported["rules"][0]["profile_id"] == str(profile.id)
    assert rule.name == payload["rules"][0]["title"]
    assert rule.standard == "INTERNAL"
    assert rule.default_severity == RuleSeverity.HIGH
    assert rule.scope == RuleScope.GLOBAL
    assert rule.target_entity == "system/global"
    assert rule.rule_spec == {
        **condition,
        "remediation_cmd": payload["rules"][0]["remediation"],
        "rationale": payload["rules"][0]["rationale"],
    }

    detail_response = await async_client.get(f"{base}/rules/{rule.id}/detail")
    assert detail_response.status_code == 200, detail_response.text
    assert detail_response.json()["condition"] == condition
    assert detail_response.json()["remediation"] == payload["rules"][0]["remediation"]

    enable_response = await async_client.patch(
        f"{base}/rules/{rule.id}/enabled", json={"is_enabled": True}
    )
    assert enable_response.status_code == 200, enable_response.text
    assert enable_response.json()["is_enabled"] is True

    await db_session.refresh(rule)
    assert rule.is_enabled is True


def _profile(enabled: bool, rules: list):
    return SimpleNamespace(name="P", is_enabled=enabled, rules=rules)


@pytest.mark.anyio
async def test_resolver_rejects_disabled_profile():
    repository = SimpleNamespace(
        get_profile_by_id=AsyncMock(return_value=_profile(False, []))
    )
    resolver = HardeningRuleResolver(repository)

    with pytest.raises(InvalidExecutionPayloadException, match="deshabilitado"):
        await resolver.resolve(
            execution_type=ExecutionType.ASSIGNED_PROFILE, profile_id=uuid.uuid4()
        )


@pytest.mark.anyio
async def test_resolver_skips_disabled_rules_in_profile():
    on = SimpleNamespace(id="R1", is_enabled=True)
    off = SimpleNamespace(id="R2", is_enabled=False)
    repository = SimpleNamespace(
        get_profile_by_id=AsyncMock(return_value=_profile(True, [on, off]))
    )
    resolver = HardeningRuleResolver(repository)

    resolved = await resolver.resolve(
        execution_type=ExecutionType.ASSIGNED_PROFILE, profile_id=uuid.uuid4()
    )

    assert [r.id for r in resolved] == ["R1"]
