import uuid
from sqlalchemy.ext.asyncio import AsyncSession

from app.clients.models import Client, client_technicians
from app.users.models import User


class ClientFactory:
    @staticmethod
    def build(
        name: str | None = None,
        is_active: bool = True,
        **overrides,
    ) -> Client:
        return Client(
            id=overrides.pop("id", uuid.uuid4()),
            name=name or overrides.pop(
                "name", f"Client_{uuid.uuid4().hex[:8]}"
            ),
            tax_id=overrides.pop("tax_id", f"TAX-{uuid.uuid4().hex[:12]}"),
            contact_email=overrides.pop(
                "contact_email", f"client-{uuid.uuid4().hex[:8]}@example.com"
            ),
            contact_phone=overrides.pop("contact_phone", "+15555550100"),
            address=overrides.pop("address", "100 Test Street"),
            is_active=is_active,
            **overrides,
        )

    @staticmethod
    async def create(
        db: AsyncSession,
        name: str | None = None,
        is_active: bool = True,
        technicians: list[User] | None = None,
        **kwargs,
    ) -> Client:
        client = ClientFactory.build(
            name=name,
            is_active=is_active,
            **kwargs,
        )
        db.add(client)
        await db.flush()

        if technicians:
            for tech in technicians:
                stmt = client_technicians.insert().values(
                    client_id=client.id,
                    user_id=tech.id,
                )
                await db.execute(stmt)
            await db.flush()

        return client