"""
Módulo de Dependencias para el Dominio de Clientes.
"""

from typing import Callable
from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.api import require_permission
from app.clients.api import ClientsAPI
from app.clients.permissions import ClientPermission
from app.clients.service import ClientService
from app.core.events.interfaces import IEventPublisher
from app.core.rbac.context import AuthenticatedUser
from app.devices.api import DevicesAPI
from app.infrastructure.brokers.factory import get_event_publisher
from app.infrastructure.db.database import get_db
from app.users.api import UsersAPI


def get_users_api(db: AsyncSession = Depends(get_db)) -> UsersAPI:
    return UsersAPI(db=db)


def get_clients_api(db: AsyncSession = Depends(get_db)) -> ClientsAPI:
    return ClientsAPI(db=db)


def get_devices_api(db: AsyncSession = Depends(get_db)) -> DevicesAPI:
    return DevicesAPI(db=db)


def get_client_service(
    db: AsyncSession = Depends(get_db),
    publisher: IEventPublisher = Depends(get_event_publisher),
    users_api: UsersAPI = Depends(get_users_api),
    devices_api: DevicesAPI = Depends(get_devices_api),
) -> ClientService:
    return ClientService(
        db=db,
        publisher=publisher,
        users_api=users_api,
        devices_api=devices_api,
    )


def require_client_permission(permission: ClientPermission) -> Callable[..., AuthenticatedUser]:
    """Inyecta la validación del permiso específico dentro del dominio de clientes."""
    return require_permission(permission.value)