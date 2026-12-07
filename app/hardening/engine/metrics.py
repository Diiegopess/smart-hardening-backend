"""Cálculo y agregación pura de métricas de auditoría."""

from typing import Any, Dict, Sequence


def build_audit_metrics_summary(
    findings: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """Calcula totales acumulados y score consolidado sin acoplarse al origen de los datos."""
    passed = sum(f.get("status") == "PASSED" for f in findings)
    partial = sum(f.get("status") == "PARTIAL" for f in findings)
    failed = sum(f.get("status") == "FAILED" for f in findings)
    applicable = [f for f in findings if f.get("status") != "NOT_APPLICABLE"]
    overall_score = round(sum(f["compliance_score"] for f in applicable) / len(applicable), 2) if applicable else 100.0
    return {
        "score": overall_score,
        "overall_score": overall_score,
        "total_passed": passed,
        "total_partial": partial,
        "total_failed": failed,
        "total_not_applicable": sum(f.get("status") == "NOT_APPLICABLE" for f in findings),
        "total_rules_evaluated": len(findings),
    }