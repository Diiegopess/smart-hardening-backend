"""
Seeder del Dominio de Usuarios / RBAC.
Sincroniza permisos globales y crea el perfil inicial del superadministrador.
"""

import logging
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.core.config import settings
from app.core.rbac.permissions import get_all_system_permissions
from app.infrastructure.db.seeder_registry import SeederRegistry
from app.users.models import Permission, Role, User
from app.users.constants import PROTECTED_SYSTEM_ROLE

logger = logging.getLogger(__name__)


async def _seed_rbac(session) -> tuple[Role, Role]:
    """Sincroniza permisos y asegura el catálogo de roles del sistema."""
    system_permissions = get_all_system_permissions()

    res_perm = await session.execute(select(Permission))
    existing_perms = {p.code: p for p in res_perm.scalars().all()}

    # Insertar únicamente los permisos no registrados en la tabla
    for code, desc in system_permissions.items():
        if code not in existing_perms:
            new_perm = Permission(code=code, description=desc)
            session.add(new_perm)
            existing_perms[code] = new_perm
            logger.info(f"[SEED_USERS] Permiso creado: {code}")

    await session.flush()

    all_permissions = list(existing_perms.values())
    role_definitions = {
        "ADMIN": "Administrador del sistema con acceso total",
        PROTECTED_SYSTEM_ROLE: "Rol inmutable reservado para la cuenta dedicada del sistema",
        "MANTENIMIENTO": "Mantenimiento: administra perfiles y reglas de evaluación de hardening",
        "TECHNICIAN": "Técnico de operación, conectividad y hardening de dispositivos",
        "AUDITOR": "Auditor del sistema",
        "USER": "Usuario estándar del sistema",
    }
    technician_permission_codes = (
        "clients:read",
        "devices:read",
        "devices:test_connection",
        "vdoms:read",
        "vdoms:create",
        "hardening:read",
        "hardening:execute",
    )
    maintenance_permission_codes = (
        "hardening:read",
        "hardening:write",
        "hardening:manage",
    )
    # La gestión de perfiles y reglas es exclusiva de MANTENIMIENTO
    maintenance_only_codes = {"hardening:write", "hardening:manage"}
    res_roles = await session.execute(
        select(Role).options(selectinload(Role.permissions)).where(
            Role.name.in_(role_definitions)
        )
    )
    roles_by_name = {role.name: role for role in res_roles.scalars().all()}

    for role_name, description in role_definitions.items():
        role = roles_by_name.get(role_name)
        if role is None:
            role = Role(name=role_name, description=description)
            session.add(role)
            logger.info(f"[SEED_USERS] Rol {role_name} creado.")
        else:
            role.description = description

        if role_name == PROTECTED_SYSTEM_ROLE:
            role.permissions = all_permissions
        elif role_name == "ADMIN":
            role.permissions = [
                p for p in all_permissions if p.code not in maintenance_only_codes
            ]
        elif role_name == "MANTENIMIENTO":
            role.permissions = [
                existing_perms[code] for code in maintenance_permission_codes
            ]
        elif role_name == "TECHNICIAN":
            role.permissions = [
                existing_perms[code] for code in technician_permission_codes
            ]
        else:
            role.permissions = []
        roles_by_name[role_name] = role

    await session.flush()
    return roles_by_name["ADMIN"], roles_by_name[PROTECTED_SYSTEM_ROLE]


async def _seed_superuser_user(
    session,
    admin_role: Role,
    system_role: Role,
) -> None:
    """Crea la fila raíz User para el superadministrador."""
    stmt_user = (
        select(User)
        .options(selectinload(User.roles))
        .where(User.email == settings.FIRST_SUPERUSER_EMAIL)
    )
    res_user = await session.execute(stmt_user)
    system_user = res_user.scalar_one_or_none()

    if system_user:
        system_user.is_active = True
        system_user.is_superuser = True
        for role in (admin_role, system_role):
            if all(existing.id != role.id for existing in system_user.roles):
                system_user.roles.append(role)
        logger.info(
            f"[SEED_USERS] Usuario {settings.FIRST_SUPERUSER_EMAIL} verificado."
        )
        return

    admin_user = User(
        email=settings.FIRST_SUPERUSER_EMAIL,
        full_name=settings.FIRST_SUPERUSER_FULL_NAME,
        is_active=True,
        is_superuser=True,
        roles=[admin_role, system_role],
    )
    session.add(admin_user)
    await session.flush()
    logger.info(f"[SEED_USERS] Perfil de superusuario creado: {settings.FIRST_SUPERUSER_EMAIL}")


@SeederRegistry.register
async def seed_users_domain(session) -> None:
    """Punto de entrada de seeding para el dominio de Usuarios."""
    admin_role, system_role = await _seed_rbac(session)
    await _seed_superuser_user(session, admin_role, system_role)