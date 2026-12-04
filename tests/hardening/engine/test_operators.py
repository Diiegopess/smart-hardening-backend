import pytest
from app.hardening.engine.operators import OperatorRegistry


@pytest.mark.unit
@pytest.mark.parametrize(
    "actual, expected, expected_result",
    [
        ("enable", "enable", True),
        ("  ENABLE  ", "enable", True),  # Valida la limpieza de espacios y mayúsculas (strip y lower)
        ("enable", "disable", False),
        (None, None, True),
        (None, "enable", False),
        (123, "123", True),               # Valida conversión implícita a string
    ],
)
def test_equals_operator(actual, expected, expected_result):
    """Verifica que el operador equals compare correctamente ignorando espacios y mayúsculas."""
    result = OperatorRegistry.equals(actual, expected)
    assert result == expected_result


@pytest.mark.unit
@pytest.mark.parametrize(
    "actual, expected, expected_result",
    [
        (5, 10, True),
        (10, 10, True),
        (15, 10, False),
        ("5", 10, True),          # Valida conversión automática a float
        ("abc", 10, False),       # Valida manejo defensivo ante textos no numéricos
        (None, 10, False),
    ],
)
def test_lte_operator(actual, expected, expected_result):
    """Verifica el operador 'lte' (menor o igual que) con conversión numérica segura."""
    result = OperatorRegistry.lte(actual, expected)
    assert result == expected_result


@pytest.mark.unit
@pytest.mark.parametrize(
    "actual, expected_list, expected_result",
    [
        ("admin", ["admin", "root", "user"], True),
        ("  ADMIN  ", ["admin", "root"], True),
        ("guest", ["admin", "root"], False),
        (None, ["admin"], False),
        ("admin", "no-es-una-lista", False),  # Valida protección si el parámetro no es una lista
    ],
)
def test_in_list_operator(actual, expected_list, expected_result):
    """Verifica que el operador 'in_list' detecte si un valor está dentro de una lista permitida."""
    result = OperatorRegistry.in_list(actual, expected_list)
    assert result == expected_result


@pytest.mark.unit
@pytest.mark.parametrize(
    "actual, expected_result",
    [
        ("config system global", True),
        ("", False),
        (None, False),
        ([], False),
    ],
)
def test_not_empty_operator(actual, expected_result):
    """Verifica que el operador 'not_empty' valide correctamente campos vacíos o nulos."""
    result = OperatorRegistry.not_empty(actual)
    assert result == expected_result

@pytest.mark.unit
@pytest.mark.parametrize(
    "actual, expected, expected_result",
    [
        ("enable", "disable", True),
        ("enable", "enable", False),
        (None, "enable", False),
    ],
)
def test_not_equals_operator(actual, expected, expected_result):
    """Verifica el operador 'not_equals'."""
    result = OperatorRegistry.not_equals(actual, expected)
    assert result == expected_result


@pytest.mark.unit
def test_not_equals_does_not_pass_when_actual_value_is_missing():
    assert OperatorRegistry.not_equals(None, None) is False


@pytest.mark.unit
@pytest.mark.parametrize(
    "actual, expected, expected_result",
    [
        (15, 10, True),
        (10, 10, True),
        (5, 10, False),
        ("abc", 10, False),  # Manejo defensivo ante no numéricos
    ],
)
def test_gte_operator(actual, expected, expected_result):
    """Verifica el operador 'gte' (mayor o igual que)."""
    result = OperatorRegistry.gte(actual, expected)
    assert result == expected_result


@pytest.mark.unit
@pytest.mark.parametrize(
    "actual, expected_range, expected_result",
    [
        (5, [1, 10], True),
        (1, [1, 10], True),
        (10, [1, 10], True),
        (15, [1, 10], False),
        (5, [1], False),       # Rango inválido (menos de 2 elementos)
        ("abc", [1, 10], False),
    ],
)
def test_range_inclusive_operator(actual, expected_range, expected_result):
    """Verifica el operador 'range_inclusive' (valores dentro de un rango numérico)."""
    result = OperatorRegistry.range_inclusive(actual, expected_range)
    assert result == expected_result


@pytest.mark.unit
@pytest.mark.parametrize(
    "actual, pattern, expected_result",
    [
        ("admin_user", r"^root_", True),     # No hace match con el patrón -> True
        ("root_admin", r"^root_", False),    # Sí hace match -> por lo tanto 'not_regex' da False
        (None, r"^root_", False),
    ],
)
def test_not_regex_match_operator(actual, pattern, expected_result):
    """Verifica el operador 'not_regex_match'."""
    result = OperatorRegistry.not_regex_match(actual, pattern)
    assert result == expected_result


@pytest.mark.unit
@pytest.mark.parametrize(
    "actual, forbidden_list, expected_result",
    [
        ("telnet", ["telnet", "http"], False),  # Está prohibido -> False
        ("ssh", ["telnet", "http"], True),     # No está prohibido -> True
        ("", ["telnet"], False),               # Valor vacío no pasa
        (None, ["telnet"], False),
    ],
)
def test_not_in_operator(actual, forbidden_list, expected_result):
    """Verifica el operador 'not_in' (listas de exclusión)."""
    result = OperatorRegistry.not_in(actual, forbidden_list)
    assert result == expected_result


@pytest.mark.unit
@pytest.mark.parametrize(
    "actual, expected_result",
    [
        (None, True),
        ("", True),
        (" \t\n ", True),
        ([], True),
        ([None, "", "  "], True),
        ("ssh ping", True),
        (["ssh", "ping"], True),
        ("HTTP", False),
        ("ssh\tHTTPS\nping", False),
        (["ssh", " HTTPS "], False),
        ("https-alt", True),
        (False, False),
        (0, False),
        ({}, False),
    ],
)
def test_disjoint_tokens_handles_empty_values_and_forbidden_tokens(actual, expected_result):
    assert OperatorRegistry.evaluate(
        "disjoint_tokens", actual, ["http", "https"]
    ) is expected_result


@pytest.mark.unit
@pytest.mark.parametrize("actual", [None, "", [], "ssh"])
@pytest.mark.parametrize("forbidden", [None, "http", {}])
def test_disjoint_tokens_rejects_invalid_forbidden_list(actual, forbidden):
    assert OperatorRegistry.disjoint_tokens(actual, forbidden) is False


@pytest.mark.unit
@pytest.mark.parametrize("actual", [None, "", [], "http https"])
def test_disjoint_tokens_accepts_empty_forbidden_list(actual):
    assert OperatorRegistry.disjoint_tokens(actual, []) is True


@pytest.mark.unit
def test_negative_collection_operators_reject_missing_or_invalid_values():
    assert OperatorRegistry.nested_property_not_in(None, ["disabled"]) is False
    assert OperatorRegistry.subset_of(None, ["read", "write"]) is False
    assert OperatorRegistry.not_in("active", None) is False


@pytest.mark.unit
@pytest.mark.parametrize(
    "actual, allowed_list, expected_result",
    [
        (["read", "write"], ["read", "write", "execute"], True),
        ([], ["read", "write"], True),  # Lista vacía se considera subconjunto válido
        (["admin"], ["read", "write"], False),
    ],
)
def test_subset_of_operator(actual, allowed_list, expected_result):
    """Verifica el operador 'subset_of'."""
    result = OperatorRegistry.subset_of(actual, allowed_list)
    assert result == expected_result


@pytest.mark.unit
@pytest.mark.parametrize(
    "operator, actual, expected, expected_result",
    [
        ("equals", " ON ", "on", True),
        ("not_equals", "on", "off", True),
        ("lte", "7", 7, True),
        ("gte", 8, "7", True),
        ("range_inclusive", 5, [1, 5], True),
        ("not_regex_match", "operator", r"^admin", True),
        ("in_list", " ADMIN ", ["admin", "user"], True),
        ("not_in", "ssh", ["telnet", "http"], True),
        ("disjoint_tokens", "fgfm auto-ipsec", ["https", "ping"], True),
        ("contains_token", "https ssh ping", "SSH", True),
        ("not_contains", "secure service", "insecure", True),
        ("not_empty", {"hostname": "firewall"}, None, True),
        ("is_absent", None, None, True),
        (
            "not_both_contain",
            {"allowaccess": "https", "trusthost": "ssh"},
            {"field_a": "allowaccess", "field_b": "trusthost", "target_value": "https"},
            True,
        ),
        (
            "contains_object",
            [{"name": "admin", "status": "enable"}],
            {"name": "ADMIN", "status": "ENABLE"},
            True,
        ),
        (
            "nested_property_not_in",
            [{"name": "admin"}, {"name": "operator"}],
            ["disabled"],
            True,
        ),
        ("subset_of", ["read", "write"], ["read", "write", "execute"], True),
        ("in", "ADMIN", ["admin"], True),
    ],
)
def test_operator_registry_operators(operator, actual, expected, expected_result):
    assert OperatorRegistry.evaluate(operator, actual, expected) is expected_result


@pytest.mark.unit
@pytest.mark.parametrize(
    "operator, actual, expected, expected_result",
    [
        ("equals", None, "enabled", False),
        ("not_equals", None, "enabled", False),
        ("lte", "invalid", 10, False),
        ("gte", None, 1, False),
        ("range_inclusive", 3, [1], False),
        ("not_regex_match", None, "root", False),
        ("in_list", None, ["root"], False),
        ("not_in", " ", ["root"], False),
        ("disjoint_tokens", "ssh https", ["https"], False),
        ("contains_token", "https ssh", "http", False),
        ("not_contains", "HTTPS", "https", False),
        ("not_empty", [], None, False),
        ("is_absent", {"present": True}, None, False),
        (
            "not_both_contain",
            {"allowaccess": "https", "trusthost": "https"},
            {"field_a": "allowaccess", "field_b": "trusthost", "target_value": "https"},
            False,
        ),
        ("contains_object", [{"name": "guest"}], {"name": "admin"}, False),
        ("nested_property_not_in", [{"name": "disabled"}], ["disabled"], False),
        ("subset_of", ["admin"], ["read", "write"], False),
        ("in", "guest", ["admin"], False),
    ],
)
def test_operator_registry_rejects_violations(
    operator,
    actual,
    expected,
    expected_result,
):
    assert OperatorRegistry.evaluate(operator, actual, expected) is expected_result