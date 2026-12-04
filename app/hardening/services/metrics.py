"""Cálculo y agregación pura de métricas de auditoría."""

from typing import Any, Dict, Sequence


def build_audit_metrics_summary(
    findings: Sequence[Dict[str, Any]],
    scores: Sequence[float],
) -> Dict[str, Any]:
    """Calcula totales acumulados y score consolidado sin acoplarse al origen de los datos."""
    overall_score = round(sum(scores) / len(scores), 2) if scores else 0.0
    return {
        "score": overall_score,
        "overall_score": overall_score,
        "total_passed": sum(f.get("status") == "PASSED" for f in findings),
        "total_partial": sum(f.get("status") == "PARTIAL" for f in findings),
        "total_failed": sum(f.get("status") == "FAILED" for f in findings),
        "total_not_applicable": sum(f.get("status") == "NOT_APPLICABLE" for f in findings),
        "total_rules_evaluated": len(findings),
    }