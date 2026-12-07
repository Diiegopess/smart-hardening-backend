from uuid import uuid4

from app.hardening.exporters.base import finding_fields
from app.hardening.models import FindingStatus, RuleSeverity
from app.hardening.schemas import FindingResponse


def test_response_and_export_use_deterministic_templates():
    finding = FindingResponse.model_validate({
        "rule_id": uuid4(), "rule_code": "TEST-1", "rule_name": "Control",
        "status": FindingStatus.FAILED, "severity": RuleSeverity.HIGH,
        "compliance_score": 0, "expected_value": "Criterio",
        "details": {
            "finding_translation": "Resultado de la regla",
            "evidence_summary": "Evidencia de la regla",
        },
    })
    fields = dict(finding_fields(finding))
    assert finding.details is not None
    assert finding.details.finding_translation == "Resultado de la regla"
    assert finding.details.evidence_summary == "Evidencia de la regla"
    assert "current_value" not in finding.model_dump()
    assert fields["Resultado observado"] == "Resultado de la regla"
    assert fields["Evidencia técnica"] == "Evidencia de la regla"
