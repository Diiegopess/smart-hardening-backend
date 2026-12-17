# app/infrastructure/db/init_db.py
"""
Módulo de Infraestructura de Base de Datos.
Cero imports de dominios (Users, Auth, Hardening).
"""

import logging
from app.infrastructure.db.database import AsyncSessionLocal
from app.infrastructure.db.seeder_registry import SeederRegistry

logger = logging.getLogger(__name__)


async def init_db() -> None:
    """Ejecuta seeders sobre un esquema previamente instalado por Alembic."""
    async with AsyncSessionLocal() as session:
        try:
            # Corre lo que se haya registrado pasivamente en el arranque
            await SeederRegistry.run_all_seeders(session)
            await session.commit()
            logger.info("[INIT_DB] Base de datos e inicializadores completados.")
        except Exception as e:
            await session.rollback()
            logger.error(f"[INIT_DB_ERROR] Fallo en la inicialización: {e}", exc_info=True)
            raise