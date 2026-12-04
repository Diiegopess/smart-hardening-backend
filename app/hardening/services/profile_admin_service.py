"""Administración de perfiles y reglas de hardening importables vía JSON."""

from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from app.hardening.exceptions import (
    CannotDeleteSystemProfileException,
    ProfileConflictException,
    RuleIdConflictException,
    RuleNotFoundException,
)
from app.hardening.models import HardeningProfile, HardeningRule, ProfileType
from app.hardening.repository import HardeningRepository
from app.hardening.schemas import (
    HardeningProfileDetailResponse,
    HardeningProfileImportRequest,
    HardeningProfileUpdateRequest,
    HardeningRuleDetailResponse,
    HardeningRuleImportItem,
    ProfileCategory,
)

_RULE_DETAIL_ONLY_FIELDS = {"id", "profile_id", "is_enabled"}


class ProfileAdminService:
    """Casos de uso transaccionales de alta, consulta, sincronización y baja de perfiles."""

    def __init__(self, repository: HardeningRepository):
        self.repository = repository

    # --- Mapeos ---

    @staticmethod
    def build_rule_data(
        item: HardeningRuleImportItem,
        standard: str,
        target_platform: str,
        category: str,
    ) -> Dict[str, Any]:
        """Traduce un ítem JSON a los atributos persistibles de HardeningRule."""
        spec: Dict[str, Any] = dict(item.condition)
        if item.remediation is not None:
            spec["remediation_cmd"] = item.remediation
        if item.rationale is not None:
            spec["rationale"] = item.rationale
        if item.compliance_criterion is not None:
            spec["compliance_criterion"] = item.compliance_criterion
        if item.finding_explanation is not None:
            spec["finding_explanation"] = item.finding_explanation
        return {
            "code": item.rule_id,
            "name": item.title,
            "description": item.description,
            "category": item.category or category,
            "standard": standard,
            "target_platform": target_platform,
            "default_severity": item.severity,
            "scope": item.scope,
            "target_entity": item.target_endpoint.lstrip("/"),
            "compatibility": item.compatibility or {"platforms": [target_platform]},
            "rule_spec": spec,
        }

    @staticmethod
    def new_rule(data: Dict[str, Any], is_enabled: bool) -> HardeningRule:
        """Crea una regla con UUID propio, sin reutilizar identidades de otros perfiles."""
        return HardeningRule(id=uuid4(), is_enabled=is_enabled, **data)

    @classmethod
    def sync_rules(
        cls,
        profile: HardeningProfile,
        items: List[HardeningRuleImportItem],
        standard: str,
        target_platform: str,
        category: str,
        enable_new_rules: bool,
    ) -> None:
        """Reemplaza las reglas del perfil conservando el UUID de los códigos que persisten.

        Las reglas retiradas del perfil se eliminan físicamente (delete-orphan).
        """
        existing = {rule.code: rule for rule in profile.rules}
        synced: List[HardeningRule] = []
        for item in items:
            data = cls.build_rule_data(item, standard, target_platform, category)
            rule = existing.get(item.rule_id)
            if rule is None:
                rule = cls.new_rule(data, is_enabled=enable_new_rules)
            else:
                for field, value in data.items():
                    setattr(rule, field, value)
            synced.append(rule)
        profile.rules = synced

    @staticmethod
    def _to_rule_detail(rule: HardeningRule) -> HardeningRuleDetailResponse:
        spec = dict(rule.rule_spec or {})
        remediation = spec.pop("remediation_cmd", None)
        rationale = spec.pop("rationale", None)
        compliance_criterion = spec.pop("compliance_criterion", None)
        finding_explanation = spec.pop("finding_explanation", None)
        return HardeningRuleDetailResponse(
            id=rule.id,
            profile_id=rule.profile_id,
            rule_id=rule.code,
            title=rule.name,
            description=rule.description,
            severity=rule.default_severity,
            scope=rule.scope,
            target_endpoint=rule.target_entity,
            condition=spec or dict(rule.rule_spec or {}),
            remediation=remediation,
            rationale=rationale,
            compliance_criterion=compliance_criterion,
            finding_explanation=finding_explanation,
            category=rule.category,
            compatibility=rule.compatibility,
            is_enabled=rule.is_enabled,
        )

    @classmethod
    def to_detail(cls, profile: HardeningProfile) -> HardeningProfileDetailResponse:
        rules = sorted(profile.rules, key=lambda r: r.code)
        return HardeningProfileDetailResponse(
            id=profile.id,
            name=profile.name,
            code=profile.code,
            description=profile.description,
            version=profile.version,
            target_platform=profile.target_platform,
            category=profile.category,
            standard=profile.standard,
            profile_type=profile.profile_type,
            is_enabled=profile.is_enabled,
            created_at=profile.created_at,
            updated_at=profile.updated_at,
            rules=[cls._to_rule_detail(r) for r in rules],
        )

    @staticmethod
    def _to_import_item(detail: HardeningRuleDetailResponse) -> HardeningRuleImportItem:
        return HardeningRuleImportItem(
            **detail.model_dump(exclude=_RULE_DETAIL_ONLY_FIELDS)
        )

    @classmethod
    def to_export(cls, profile: HardeningProfile) -> HardeningProfileImportRequest:
        detail = cls.to_detail(profile)
        return HardeningProfileImportRequest(
            name=detail.name,
            code=detail.code or str(detail.id),
            standard=detail.standard,
            description=detail.description,
            version=detail.version,
            target_platform=detail.target_platform,
            category=ProfileCategory(detail.category),
            rules=[cls._to_import_item(r) for r in detail.rules],
        )

    # --- Helpers ---

    async def _get_rule(self, rule_id: UUID) -> HardeningRule:
        rule = await self.repository.get_rule(rule_id)
        if rule is None:
            raise RuleNotFoundException(str(rule_id))
        return rule

    async def _assert_rule_code_available(
        self, profile_id: UUID, code: str, current_rule_id: Optional[UUID] = None
    ) -> None:
        existing = await self.repository.find_rule_by_code(profile_id, code)
        if existing is not None and existing.id != current_rule_id:
            raise RuleIdConflictException([code])

    # --- Casos de uso ---

    async def import_profile_from_payload(
        self, payload: HardeningProfileImportRequest, created_by: UUID
    ) -> HardeningProfileDetailResponse:
        if await self.repository.find_profile_by_code(payload.code):
            raise ProfileConflictException("code", payload.code)
        if await self.repository.find_profile_by_name(payload.name):
            raise ProfileConflictException("name", payload.name)

        standard = payload.standard or payload.code
        category = payload.category.value
        try:
            profile = HardeningProfile(
                id=uuid4(),
                name=payload.name,
                code=payload.code,
                description=payload.description,
                version=payload.version,
                target_platform=payload.target_platform,
                category=category,
                standard=standard,
                profile_type=ProfileType.CUSTOM,
                is_enabled=False,
                created_by=created_by,
                rules=[
                    self.new_rule(
                        self.build_rule_data(
                            item, standard, payload.target_platform, category
                        ),
                        is_enabled=False,
                    )
                    for item in payload.rules
                ],
            )
            await self.repository.add_profile(profile)
            profile_id = profile.id
            await self.repository.commit()
        except Exception:
            await self.repository.rollback()
            raise

        return self.to_detail(await self.repository.get_profile_with_rules(profile_id))

    async def get_profile_detail(self, profile_id: UUID) -> HardeningProfileDetailResponse:
        return self.to_detail(await self.repository.get_profile_with_rules(profile_id))

    async def export_profile(self, profile_id: UUID) -> HardeningProfileImportRequest:
        return self.to_export(await self.repository.get_profile_with_rules(profile_id))

    async def update_profile(
        self, profile_id: UUID, payload: HardeningProfileUpdateRequest
    ) -> HardeningProfileDetailResponse:
        profile = await self.repository.get_profile_with_rules(profile_id)
        data = payload.model_dump(exclude_unset=True, exclude={"rules"})

        try:
            new_name = data.get("name")
            if new_name and new_name != profile.name:
                if await self.repository.find_profile_by_name(new_name):
                    raise ProfileConflictException("name", new_name)
                profile.name = new_name
            for field in ("description", "version", "target_platform"):
                if field in data and (data[field] is not None or field == "description"):
                    setattr(profile, field, data[field])
            if payload.category is not None:
                profile.category = payload.category.value

            if payload.rules is not None:
                self.sync_rules(
                    profile,
                    payload.rules,
                    standard=profile.standard,
                    target_platform=profile.target_platform,
                    category=profile.category,
                    enable_new_rules=False,
                )
            elif {"target_platform", "category"} & data.keys():
                for rule in profile.rules:
                    rule.target_platform = profile.target_platform
                    rule.category = profile.category
                    rule.compatibility = {
                        **(rule.compatibility or {}),
                        "platforms": [profile.target_platform],
                    }

            await self.repository.commit()
        except Exception:
            await self.repository.rollback()
            raise

        return self.to_detail(await self.repository.get_profile_with_rules(profile_id))

    async def delete_profile(
        self, profile_id: UUID, *, allow_system_profile: bool = False
    ) -> None:
        """Elimina físicamente el perfil y sus reglas; los reportes conservan sus snapshots."""
        profile = await self.repository.get_profile_by_id(profile_id)
        if profile.is_system_profile and not allow_system_profile:
            raise CannotDeleteSystemProfileException(str(profile_id))
        try:
            await self.repository.delete_profile(profile)
            await self.repository.commit()
        except Exception:
            await self.repository.rollback()
            raise

    # --- Reglas individuales ---

    async def get_rule_detail(self, rule_id: UUID) -> HardeningRuleDetailResponse:
        return self._to_rule_detail(await self._get_rule(rule_id))

    async def export_rule(self, rule_id: UUID) -> HardeningRuleImportItem:
        return self._to_import_item(await self.get_rule_detail(rule_id))

    async def import_rule(
        self, profile_id: UUID, item: HardeningRuleImportItem
    ) -> HardeningRuleDetailResponse:
        profile = await self.repository.get_profile_by_id(profile_id)
        await self._assert_rule_code_available(profile.id, item.rule_id)
        try:
            rule = self.new_rule(
                self.build_rule_data(
                    item,
                    profile.standard or profile.code or "CUSTOM",
                    profile.target_platform,
                    profile.category,
                ),
                is_enabled=False,
            )
            rule.profile_id = profile.id
            await self.repository.add_rule(rule)
            rule_id = rule.id
            await self.repository.commit()
        except Exception:
            await self.repository.rollback()
            raise
        return await self.get_rule_detail(rule_id)

    async def update_rule(
        self, rule_id: UUID, item: HardeningRuleImportItem
    ) -> HardeningRuleDetailResponse:
        rule = await self._get_rule(rule_id)
        await self._assert_rule_code_available(rule.profile_id, item.rule_id, rule.id)
        try:
            data = self.build_rule_data(
                item, rule.standard, rule.target_platform, rule.category
            )
            for field, value in data.items():
                setattr(rule, field, value)
            await self.repository.commit()
        except Exception:
            await self.repository.rollback()
            raise
        return await self.get_rule_detail(rule_id)

    async def delete_rule(self, rule_id: UUID) -> None:
        rule = await self._get_rule(rule_id)
        try:
            await self.repository.delete_rule(rule)
            await self.repository.commit()
        except Exception:
            await self.repository.rollback()
            raise

    # --- Habilitar / deshabilitar ---

    async def set_profile_enabled(
        self, profile_id: UUID, is_enabled: bool
    ) -> HardeningProfileDetailResponse:
        profile = await self.repository.get_profile_by_id(profile_id)
        profile.is_enabled = is_enabled
        await self.repository.commit()
        return self.to_detail(await self.repository.get_profile_with_rules(profile_id))

    async def set_rule_enabled(
        self, rule_id: UUID, is_enabled: bool
    ) -> HardeningRuleDetailResponse:
        rule = await self._get_rule(rule_id)
        rule.is_enabled = is_enabled
        await self.repository.commit()
        return await self.get_rule_detail(rule_id)
