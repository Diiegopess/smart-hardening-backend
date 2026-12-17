# app/hardening/seeder.py

import json
import logging
from pathlib import Path
from uuid import uuid4

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.hardening.models import HardeningProfile, ProfileType
from app.hardening.repository import HardeningRepository
from app.hardening.schemas import HardeningProfileImportRequest
from app.hardening.services.profile_admin_service import ProfileAdminService
from app.infrastructure.db.seeder_registry import SeederRegistry

logger = logging.getLogger(__name__)


@SeederRegistry.register
async def seed_hardening_data(session: AsyncSession) -> None:
    """Seeder declarativo: lee manifiestos JSON y crea/actualiza perfiles de sistema
    con sus reglas propias (HardeningRule), sincronizadas por código.
    """
    repository = HardeningRepository(session)

    benchmarks_dir = Path(__file__).resolve().parent / "benchmarks"
    if not benchmarks_dir.exists():
        logger.warning(f"--> [HARDENING SEEDER] No existe el directorio de benchmarks: {benchmarks_dir}")
        return

    json_files = sorted(list(benchmarks_dir.rglob("*.json")))
    if not json_files:
        logger.warning(f"--> [HARDENING SEEDER] No se encontraron archivos JSON en: {benchmarks_dir}")
        return

    for file_path in json_files:
        logger.info(f"--> [HARDENING SEEDER] Procesando manifiesto: {file_path.name}")
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                benchmark = json.load(f)

            try:
                manifest = HardeningProfileImportRequest.model_validate(benchmark)
            except ValidationError as exc:
                logger.warning(f"--> [HARDENING SEEDER] Estructura inválida en {file_path.name}: {exc}. Omite proceso.")
                continue

            if not manifest.rules:
                continue

            # Las reglas pertenecen a un perfil: sin perfil de sistema no hay reglas que sembrar.
            if not benchmark.get("is_system_profile", True):
                logger.warning(
                    f"--> [HARDENING SEEDER] {file_path.name} no es un perfil de sistema. Omite proceso."
                )
                continue

            standard = manifest.standard or manifest.code
            target_platform = manifest.target_platform
            category = manifest.category.value

            # `code` es la clave natural única (uq_hardening_profiles_code); el nombre
            # solo se usa como respaldo para perfiles heredados sin código asignado.
            profile = await repository.find_profile_by_code(manifest.code, with_rules=True)
            if profile is None:
                legacy = await repository.find_system_profile_by_name(manifest.name)
                if legacy is not None and legacy.code in (None, manifest.code):
                    profile = legacy

            if profile is None:
                profile = HardeningProfile(
                    id=uuid4(),
                    name=manifest.name,
                    description=manifest.description,
                    standard=standard,
                    code=manifest.code,
                    version=manifest.version,
                    target_platform=target_platform,
                    category=category,
                    profile_type=ProfileType.SYSTEM,
                    created_by=None,
                    rules=[],
                )
                session.add(profile)
                logger.info(f"--> [HARDENING SEEDER] Perfil de sistema creado: '{manifest.name}'")
            else:
                if profile.profile_type != ProfileType.SYSTEM:
                    logger.warning(
                        f"--> [HARDENING SEEDER] El perfil con código '{manifest.code}' no era de sistema; "
                        "se reclama como perfil de sistema."
                    )
                    profile.profile_type = ProfileType.SYSTEM

                if profile.name != manifest.name:
                    name_owner = await repository.find_profile_by_name(manifest.name)
                    if name_owner is None or name_owner.id == profile.id:
                        profile.name = manifest.name
                    else:
                        logger.warning(
                            f"--> [HARDENING SEEDER] No se renombra '{profile.name}' a '{manifest.name}': "
                            "el nombre ya pertenece a otro perfil."
                        )

                profile.description = manifest.description or profile.description
                profile.standard = standard
                profile.code = manifest.code
                profile.version = manifest.version
                profile.target_platform = target_platform
                profile.category = category
                logger.info(f"--> [HARDENING SEEDER] Perfil de sistema actualizado: '{profile.name}'")

            ProfileAdminService.sync_rules(
                profile,
                manifest.rules,
                standard=standard,
                target_platform=target_platform,
                category=category,
                enable_new_rules=True,
            )

            await session.flush()

        except Exception as e:
            logger.error(f"--> [HARDENING SEEDER] Error al procesar {file_path.name}: {e}")
            raise e
