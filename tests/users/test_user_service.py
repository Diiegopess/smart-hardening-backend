import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models import AuthCredential
from app.users.exceptions import ProtectedSystemRoleError, RoleNotFoundError
from app.users.schemas import UserUpdateAdmin
from app.users.service import assign_roles_to_user, update_user
from tests.support.factories.user_factory import UserFactory


@pytest.mark.integration
async def test_update_user_persists_profile_changes(
    db_session: AsyncSession,
):
    user = await UserFactory.create_user(db_session)
    updated = await update_user(
        db=db_session,
        user_id=user.id,
        user_in=UserUpdateAdmin(
            email="updated.user@example.com",
            full_name="Updated Name",
        ),
    )

    assert updated.email == "updated.user@example.com"
    assert updated.full_name == "Updated Name"
    credential = await db_session.scalar(
        select(AuthCredential).where(AuthCredential.id == user.id)
    )
    assert credential is not None


@pytest.mark.integration
async def test_assign_roles_rejects_unknown_role_names(
    db_session: AsyncSession,
):
    user = await UserFactory.create_user(db_session)
    valid_role = await UserFactory.create_role(db_session, name="VALID_ROLE")

    with pytest.raises(RoleNotFoundError, match="TYPO_ROLE"):
        await assign_roles_to_user(
            db=db_session,
            user_id=user.id,
            role_names=[valid_role.name, "TYPO_ROLE"],
        )

    assert user.roles == []


@pytest.mark.integration
async def test_assign_roles_replaces_existing_roles(
    db_session: AsyncSession,
):
    previous_role = await UserFactory.create_role(db_session, name="PREVIOUS_ROLE")
    next_role = await UserFactory.create_role(db_session, name="NEXT_ROLE")
    user = await UserFactory.create_user(db_session, roles=[previous_role])

    updated = await assign_roles_to_user(
        db=db_session,
        user_id=user.id,
        role_names=[next_role.name],
    )

    assert [role.name for role in updated.roles] == [next_role.name]


@pytest.mark.integration
async def test_superadministrator_role_cannot_be_assigned_or_changed(
    db_session: AsyncSession,
):
    role = await UserFactory.create_role(
        db_session,
        name="SUPERADMINISTRADOR",
    )
    target = await UserFactory.create_user(
        db_session,
        is_superuser=True,
        roles=[role],
    )
    ordinary = await UserFactory.create_user(db_session)

    with pytest.raises(ProtectedSystemRoleError):
        await assign_roles_to_user(
            db=db_session,
            user_id=ordinary.id,
            role_names=["SUPERADMINISTRADOR"],
        )
    with pytest.raises(ProtectedSystemRoleError):
        await assign_roles_to_user(
            db=db_session,
            user_id=target.id,
            role_names=["USER"],
        )
    with pytest.raises(ProtectedSystemRoleError):
        await update_user(
            db=db_session,
            user_id=target.id,
            user_in=UserUpdateAdmin(full_name="Changed Name"),
        )

    assert target.is_superuser is True
    assert target.full_name == "Test User"
    assert [assigned_role.name for assigned_role in target.roles] == [
        "SUPERADMINISTRADOR"
    ]
