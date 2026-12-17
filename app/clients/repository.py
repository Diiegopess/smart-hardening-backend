"""
Módulo de Repositorio para el Dominio de Clientes.
"""

import uuid
from typing import Optional, Sequence
from sqlalchemy import delete, insert, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.clients.models import Client, client_technicians


class ClientRepository:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def get_by_id(self, client_id: uuid.UUID) -> Optional[Client]:
        """Obtiene un cliente por su UUID con los técnicos asignados cargados."""
        stmt = (
            select(Client)
            .options(selectinload(Client.assigned_technicians))
            .execution_options(populate_existing=True)
            .where(Client.id == client_id)
        )
        res = await self.db.execute(stmt)
        return res.scalar_one_or_none()

    async def get_by_name_or_tax_id(
        self,
        name: str,
        tax_id: Optional[str] = None,
        exclude_id: Optional[uuid.UUID] = None,
    ) -> Optional[Client]:
        """Verifica colisiones por nombre o identificación fiscal."""
        conditions = [Client.name == name]
        if tax_id:
            conditions.append(Client.tax_id == tax_id)

        stmt = select(Client).where(or_(*conditions))
        if exclude_id:
            stmt = stmt.where(Client.id != exclude_id)

        res = await self.db.execute(stmt)
        return res.scalars().first()

    async def get_multi(
        self,
        skip: int = 0,
        limit: int = 50,
        is_active: Optional[bool] = None,
        assigned_client_ids: Optional[list[uuid.UUID]] = None,
    ) -> Sequence[Client]:
        """Lista clientes con paginación y filtro opcional de estado."""
        stmt = (
            select(Client)
            .options(selectinload(Client.assigned_technicians))
            .offset(skip)
            .limit(limit)
            .order_by(Client.created_at.desc())
        )
        if is_active is not None:
            stmt = stmt.where(Client.is_active == is_active)
        if assigned_client_ids is not None:
            if not assigned_client_ids:
                return []
            stmt = stmt.where(Client.id.in_(assigned_client_ids))

        res = await self.db.execute(stmt)
        return res.scalars().all()

    async def create(self, client: Client) -> Client:
        self.db.add(client)
        await self.db.commit()
        await self.db.refresh(client)
        return await self.get_by_id(client.id)

    async def update(self, client: Client) -> Client:
        self.db.add(client)
        await self.db.commit()
        await self.db.refresh(client)
        return await self.get_by_id(client.id)

    async def delete(self, client: Client) -> None:
        await self.db.delete(client)
        await self.db.commit()

    async def set_assigned_technicians(
        self, client_id: uuid.UUID, technician_ids: list[uuid.UUID]
    ) -> None:
        """Sincroniza la tabla asociativa client_technicians de forma directa."""
        # 1. Eliminar asignaciones previas
        del_stmt = delete(client_technicians).where(client_technicians.c.client_id == client_id)
        await self.db.execute(del_stmt)

        # 2. Insertar nuevas asignaciones si la lista no está vacía
        if technician_ids:
            ins_stmt = insert(client_technicians).values(
                [{"client_id": client_id, "user_id": t_id} for t_id in technician_ids]
            )
            await self.db.execute(ins_stmt)

        await self.db.commit()

    async def get_client_ids_by_technician(
        self,
        user_id: uuid.UUID,
    ) -> list[uuid.UUID]:
        """Retorna los IDs de clientes activos asignados al técnico."""
        stmt = (
            select(Client.id)
            .join(client_technicians, client_technicians.c.client_id == Client.id)
            .where(
                client_technicians.c.user_id == user_id,
                Client.is_active.is_(True),
            )
            .order_by(Client.created_at.desc())
        )
        result = await self.db.execute(stmt)
        return list(result.scalars().all())