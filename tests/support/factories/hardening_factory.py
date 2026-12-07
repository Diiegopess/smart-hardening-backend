import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.hardening.models import (
    AuditFinding,
    AuditReport,
    ExecutionType,
    FindingStatus,
    HardeningProfile,
    HardeningRule,
    ProfileType,
    RuleScope,
    RuleSeverity,
)


class HardeningFactory:
    @staticmethod
    def build_rule(**overrides: Any) -> HardeningRule:
        values = {
            "id": uuid.uuid4(),
            "code": f"TEST-{uuid.uuid4().hex[:10]}",
            "name": "Test hardening rule",
            "description": "Rule created for automated tests.",
            "category": "system",
            "standard": "TEST",
            "target_platform": "fortigate",
            "default_severity": RuleSeverity.MEDIUM,
            "scope": RuleScope.VDOM,
            "is_enabled": True,
            "target_entity": "system/global",
            "compatibility": {},
            "rule_spec": {"checks": []},
        }
        values.update(overrides)
        return HardeningRule(**values)

    @staticmethod
    def build_profile(**overrides: Any) -> HardeningProfile:
        values = {
            "id": uuid.uuid4(),
            "name": f"Test profile {uuid.uuid4().hex[:8]}",
            "description": "Profile created for automated tests.",
            "standard": "TEST",
            "code": f"test_{uuid.uuid4().hex[:10]}",
            "version": "1.0.0",
            "target_platform": "fortigate",
            "category": "custom",
            "profile_type": ProfileType.CUSTOM,
            "is_enabled": True,
        }
        values.update(overrides)
        return HardeningProfile(**values)

    @staticmethod
    def build_report(**overrides: Any) -> AuditReport:
        values = {
            "id": uuid.uuid4(),
            "execution_type": ExecutionType.CUSTOM_ADHOC,
            "score": 100.0,
            "total_passed": 0,
            "total_partial": 0,
            "total_failed": 0,
            "total_not_applicable": 0,
        }
        values.update(overrides)
        return AuditReport(**values)

    @staticmethod
    def build_finding(
        rule: HardeningRule | None = None,
        **overrides: Any,
    ) -> AuditFinding:
        rule_code = f"TEST-{uuid.uuid4().hex[:10]}"
        values = {
            "id": uuid.uuid4(),
            "report_id": uuid.uuid4(),
            "rule_id": rule.id if rule is not None else None,
            "rule_snapshot": (
                rule.to_snapshot()
                if rule is not None
                else {"code": rule_code, "name": "Test hardening rule"}
            ),
            "scope": rule.scope if rule is not None else RuleScope.VDOM,
            "status": FindingStatus.PASSED,
            "compliance_score": 1.0,
            "severity": RuleSeverity.MEDIUM,
            "details": {"finding_translation": "enabled"},
            "expected_value": "enabled",
            "remediation_cmd": None,
        }
        values.update(overrides)
        return AuditFinding(**values)

    @staticmethod
    async def create_rule(
        db: AsyncSession,
        profile: HardeningProfile | None = None,
        **overrides: Any,
    ) -> HardeningRule:
        if profile is None and "profile_id" not in overrides:
            profile = await HardeningFactory.create_profile(db)
        if profile is not None:
            overrides["profile_id"] = profile.id
        rule = HardeningFactory.build_rule(**overrides)
        db.add(rule)
        await db.flush()
        return rule

    @staticmethod
    async def create_profile(
        db: AsyncSession,
        rules: list[HardeningRule] | None = None,
        **overrides: Any,
    ) -> HardeningProfile:
        profile = HardeningFactory.build_profile(rules=rules or [], **overrides)
        db.add(profile)
        await db.flush()
        return profile

    @staticmethod
    async def create_report(db: AsyncSession, **overrides: Any) -> AuditReport:
        report = HardeningFactory.build_report(**overrides)
        db.add(report)
        await db.flush()
        return report

    @staticmethod
    async def create_finding(
        db: AsyncSession,
        report: AuditReport | None = None,
        rule: HardeningRule | None = None,
        **overrides: Any,
    ) -> AuditFinding:
        report_id = overrides.pop("report_id", None)
        if report is None and report_id is None:
            report = await HardeningFactory.create_report(db)
        if rule is None and "rule_id" not in overrides:
            rule = await HardeningFactory.create_rule(db)

        finding = HardeningFactory.build_finding(
            rule=rule,
            report_id=report.id if report else report_id,
            **overrides,
        )
        db.add(finding)
        await db.flush()
        return finding
