import pytest

from app.hardening.engine.declarative import DeclarativeRuleEngine
from app.hardening.models import FindingStatus


def evaluate_interfaces(records, **condition):
    return DeclarativeRuleEngine().evaluate_rule(
        rule_meta={"id": "TEST-ACCESS", "target_entity": "system/interface"},
        rule_spec={
            "type": "collection",
            "checks": [
                {
                    "field": "allowaccess",
                    "operator": "disjoint_tokens",
                    "forbidden": ["http", "https"],
                }
            ],
            **condition,
        },
        raw_dump={"system/interface": {"results": records}},
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    "fields",
    [{}, {"allowaccess": None}, {"allowaccess": ""}, {"allowaccess": []},
     {"allowaccess": " \t "}, {"allowaccess": [None, ""]}],
)
@pytest.mark.parametrize("indexed", [False, True])
def test_empty_or_missing_collection_field_is_compliant(fields, indexed):
    record = {"name": "port1", **fields}
    records = {"port1": record} if indexed else [record]

    result = evaluate_interfaces(records)

    assert result.status == FindingStatus.PASSED
    assert result.compliance_score == 100.0


@pytest.mark.unit
def test_only_records_with_forbidden_tokens_are_violations():
    result = evaluate_interfaces([
        {"name": "absent"},
        {"name": "empty", "allowaccess": ""},
        {"name": "null", "allowaccess": None},
        {"name": "list", "allowaccess": []},
        {"name": "safe", "allowaccess": "ssh ping"},
        {"name": "unsafe", "allowaccess": "SSH HTTPS"},
    ])

    assert result.status == FindingStatus.PARTIAL
    assert result.compliance_score == 83.33
    assert "[unsafe]" in result.current_value
    for name in ("absent", "empty", "null", "list", "safe"):
        assert f"[{name}]" not in result.current_value


@pytest.mark.unit
def test_explicit_presence_filter_still_excludes_missing_fields():
    result = evaluate_interfaces(
        [{"name": "absent"}, {"name": "safe", "allowaccess": "ssh"}],
        filter={"field": "allowaccess", "operator": "not_empty"},
    )

    assert result.status == FindingStatus.PASSED
    assert result.expected_value == "1/1 elementos conformes (100% requerido)"


@pytest.mark.unit
def test_explicit_presence_check_still_rejects_missing_fields():
    result = evaluate_interfaces(
        [{"name": "absent"}],
        checks=[
            {"field": "allowaccess", "operator": "not_empty"},
            {"field": "allowaccess", "operator": "disjoint_tokens",
             "forbidden": ["http", "https"]},
        ],
    )

    assert result.status == FindingStatus.FAILED
    assert result.compliance_score == 0.0


@pytest.mark.unit
@pytest.mark.parametrize(
    "require_non_empty, expected_status",
    [(False, FindingStatus.NOT_APPLICABLE), (True, FindingStatus.FAILED)],
)
def test_empty_collection_keeps_existing_semantics(require_non_empty, expected_status):
    result = evaluate_interfaces([], require_non_empty=require_non_empty)

    assert result.status == expected_status
