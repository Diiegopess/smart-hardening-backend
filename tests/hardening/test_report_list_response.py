import uuid
from datetime import datetime, timezone

from app.hardening.schemas import AuditReportListResponse


def test_audit_report_list_response_includes_failed_count():
    response = AuditReportListResponse.model_validate(
        {
            "id": uuid.uuid4(),
            "execution_type": "FULL_STANDARD",
            "score": 50,
            "total_passed": 1,
            "total_failed": 3,
            "total_not_applicable": 0,
            "executed_at": datetime.now(timezone.utc),
        }
    )

    assert response.model_dump()["total_failed"] == 3
    assert "total_partial" not in response.model_dump()
