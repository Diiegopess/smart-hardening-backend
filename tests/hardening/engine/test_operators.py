import pytest

from app.hardening.engine.operators import OPERATORS_REGISTRY, get_nested_value
from app.hardening.engine.entity_records import FieldResolver


@pytest.mark.unit
@pytest.mark.parametrize(
    ("operator", "observed", "expected", "passed"),
    [
        ("equals", "ENABLE", "enable", True),
        ("is_configured", None, True, False),
        ("is_configured", [], False, True),
        ("not_contains_any", "ssh https", ["https"], False),
        ("not_contains_any", [{"name": "ALL"}], ["all"], False),
        ("not_contains_any", [{"name": "HTTPS"}], ["all"], True),
        ("in_range", 9, [1, 10], True),
        ("in_range", 11, [1, 10], False),
        ("not_matches", "FortiGate-1", r"^(FortiGate|FGT)", False),
        ("not_matches", "firewall", r"^(FortiGate|FGT)", True),
    ],
)
def test_deterministic_operators(operator, observed, expected, passed):
    assert OPERATORS_REGISTRY[operator](observed, expected)[0] is passed


@pytest.mark.unit
def test_field_lookup_prefers_literal_key_and_preserves_nested_defaults():
    record = {"http.status": "literal", "http": {"status": None}}
    resolver = FieldResolver(sections_profile={
        "web": {"defaults": [{"values": {"http.status": "default"}}]},
    })

    assert get_nested_value(record, "http.status") == "literal"
    assert resolver.resolve(record, "http.status", "web").value == "literal"
    assert not resolver.resolve(record, "http.status", "web").is_default
    assert resolver.resolve({"http": {"status": None}}, "http.status", "web").is_default
    assert get_nested_value({"http": {"status": "nested"}}, "http.status") == "nested"
    assert get_nested_value({}, "http.status") is None


@pytest.mark.unit
@pytest.mark.parametrize(("observed", "expected", "passed"), [
    ("7.4", "7.4.0", True),
    ("v7.4.0-build1234", "7.4", True),
    ("7.3.9", "7.4", False),
    ("invalid", "7.4", False),
    (None, "7.4", False),
])
def test_version_operator_uses_normalized_firmware_versions(observed, expected, passed):
    assert OPERATORS_REGISTRY["version_gte"](observed, expected)[0] is passed


@pytest.mark.unit
def test_version_operator_rejects_invalid_expected_version():
    with pytest.raises(ValueError, match="versión esperada"):
        OPERATORS_REGISTRY["version_gte"]("7.4", "invalid")
