from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models import AuthCredential
from app.auth.seeder import seed_auth_domain
from app.core.config import settings
from app.core.security import decode_token
from app.infrastructure.brokers.factory import get_event_publisher
from app.infrastructure.cache.redis import get_redis
from app.main import app
from app.users.constants import PROTECTED_SYSTEM_ROLE
from app.users.exceptions import ProtectedSystemRoleError
from app.users.models import User
from app.users.service import assign_roles_to_user
from app.users.seeder import seed_users_domain
from tests.support.factories.user_factory import UserFactory


@pytest.mark.integration
@pytest.mark.anyio
async def test_break_glass_login_uses_configured_credentials_and_protected_role(
    async_client,
    db_session: AsyncSession,
):
    await seed_users_domain(db_session)
    await seed_auth_domain(db_session)

    publisher = AsyncMock()
    cache_client = AsyncMock()
    previous_publisher = app.dependency_overrides.get(get_event_publisher)
    previous_cache_client = app.dependency_overrides.get(get_redis)
    app.dependency_overrides[get_event_publisher] = lambda: publisher
    app.dependency_overrides[get_redis] = lambda: cache_client
    try:
        response = await async_client.post(
            "/api/v1/auth/login",
            json={
                "email": settings.FIRST_SUPERUSER_EMAIL,
                "password": settings.FIRST_SUPERUSER_PASSWORD,
            },
        )
    finally:
        if previous_publisher is None:
            app.dependency_overrides.pop(get_event_publisher, None)
        else:
            app.dependency_overrides[get_event_publisher] = previous_publisher
        if previous_cache_client is None:
            app.dependency_overrides.pop(get_redis, None)
        else:
            app.dependency_overrides[get_redis] = previous_cache_client

    system_user = await db_session.scalar(
        select(User).where(User.email == settings.FIRST_SUPERUSER_EMAIL)
    )
    credential = await db_session.scalar(
        select(AuthCredential).where(
            AuthCredential.email == settings.FIRST_SUPERUSER_EMAIL
        )
    )
    assert response.status_code == 200, response.text
    assert system_user is not None and system_user.is_active
    assert system_user.is_superuser
    assert PROTECTED_SYSTEM_ROLE in {role.name for role in system_user.roles}
    assert credential is not None and credential.is_active
    assert decode_token(response.json()["access_token"])["sub"] == str(system_user.id)


@pytest.mark.integration
@pytest.mark.anyio
async def test_protected_role_cannot_be_assigned_or_removed_by_user_service(
    db_session: AsyncSession,
):
    await seed_users_domain(db_session)
    system_user = await db_session.scalar(
        select(User).where(User.email == settings.FIRST_SUPERUSER_EMAIL)
    )
    target = await UserFactory.create_user(db_session)

    with pytest.raises(ProtectedSystemRoleError):
        await assign_roles_to_user(
            db=db_session,
            user_id=target.id,
            role_names=[PROTECTED_SYSTEM_ROLE],
        )

    with pytest.raises(ProtectedSystemRoleError):
        await assign_roles_to_user(
            db=db_session,
            user_id=system_user.id,
            role_names=["ADMIN"],
        )
