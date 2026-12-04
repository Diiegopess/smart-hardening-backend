import uuid
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.auth.models import AuthCredential
from app.users.models import Permission, Role, User


class UserFactory:
    @staticmethod
    def build(
        email: str | None = None,
        roles: list[Role] | None = None,
        is_active: bool = True,
        is_superuser: bool = False,
        with_credentials: bool = True,
        password: str = "test-password-123",
        password_hash: str | None = None,
        **overrides,
    ) -> User:
        user_id = overrides.pop("id", uuid.uuid4())
        user_email = email or overrides.pop(
            "email", f"user_{uuid.uuid4().hex[:8]}@example.com"
        )
        credential_overrides = overrides.pop("credential_overrides", {})
        user = User(
            id=user_id,
            email=user_email,
            full_name=overrides.pop("full_name", "Test User"),
            is_active=is_active,
            is_superuser=is_superuser,
            roles=roles or [],
            **overrides,
        )
        if with_credentials:
            credential_fields = {
                "id": user_id,
                "email": user_email,
                "password_hash": password_hash or hash_password(password),
                "is_active": is_active,
                "is_email_verified": True,
                **credential_overrides,
            }
            credential_fields.setdefault("id", user_id)
            credential_fields.setdefault("email", user_email)
            user.credentials = AuthCredential(**credential_fields)
        return user

    @staticmethod
    async def create_permission(
        db: AsyncSession,
        code: str | None = None,
        description: str = "Permiso de prueba",
    ) -> Permission:
        perm_code = code or f"perm:{uuid.uuid4().hex[:8]}"
        permission = Permission(
            id=uuid.uuid4(),
            code=perm_code,
            description=description,
        )
        db.add(permission)
        await db.flush()
        return permission

    @staticmethod
    async def create_role(
        db: AsyncSession,
        name: str | None = None,
        permissions: list[Permission] | None = None,
    ) -> Role:
        role = Role(
            id=uuid.uuid4(),
            name=name or f"role_{uuid.uuid4().hex[:6]}",
            description="Rol de prueba",
            permissions=permissions or [],
        )
        db.add(role)
        await db.flush()
        return role

    @staticmethod
    async def create_user(
        db: AsyncSession,
        email: str | None = None,
        roles: list[Role] | None = None,
        is_active: bool = True,
        is_superuser: bool = False,
        with_credentials: bool = True,
        **kwargs,
    ) -> User:
        password = kwargs.pop("password", "test-password-123")
        with_credentials = kwargs.pop("with_credentials", with_credentials)
        user = UserFactory.build(
            email=email,
            roles=roles,
            is_active=is_active,
            is_superuser=is_superuser,
            with_credentials=with_credentials,
            password=password,
            **kwargs,
        )
        db.add(user)
        await db.flush()
        return user