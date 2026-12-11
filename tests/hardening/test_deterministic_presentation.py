import json
from pathlib import Path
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
            "summary": "Resumen conciso",
            "evidence_summary": "Evidencia de la regla",
        },
    })
    fields = dict(finding_fields(finding))
    assert finding.details is not None
    assert finding.details.summary == "Resumen conciso"
    assert finding.details.finding_translation == "Resultado de la regla"
    assert finding.details.evidence_summary == "Evidencia de la regla"
    assert "current_value" not in finding.model_dump()
    assert fields["Resumen del control"] == "Resumen conciso"
    assert "Resultado observado" not in fields
    assert fields["Evidencia técnica"] == "Evidencia de la regla"


def test_benchmark_result_templates_define_summaries_and_evidence():
    backend_root = Path(__file__).parents[2]
    benchmark_paths = (
        backend_root / "app/hardening/benchmarks/cis/CIS_FortiGate_Benchmark.json",
        backend_root / "app/hardening/benchmarks/fortinet_bp/Fortinet_Best_Practices.json",
    )
    for benchmark_path in benchmark_paths:
        benchmark = json.loads(benchmark_path.read_text(encoding="utf-8"))
        for rule in benchmark["rules"]:
            assert set(rule["output_template"]) == {
                "passed", "partial", "failed", "not_applicable",
            }
            for state in rule["output_template"].values():
                assert "summary" in state
                assert "finding" not in state
                assert "evidence" in state
