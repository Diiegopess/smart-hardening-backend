"""Protección de valores sensibles en evidencias de hardening."""

import re

_SENSITIVE_FIELD = re.compile(
    r"password|passwd|passphrase|secret|token|community|credential|"
    r"private[-_]?key|api[-_]?key|(?:^|[-_])psk(?:$|[-_])|"
    r"(?:^|[-_])(?:auth|priv)[-_]?(?:key|pwd|pass)(?:$|[-_])",
    re.IGNORECASE,
)


def is_sensitive_evidence_field(field: str) -> bool:
    field = re.sub(r"\s*\(default\)$", "", field, flags=re.IGNORECASE)
    return bool(_SENSITIVE_FIELD.search(field))


def protect_evidence_value(field: str, value: str) -> str:
    if is_sensitive_evidence_field(field) or (
        value.lstrip().startswith(("{", "[")) and "{" in value
    ):
        return "Valor protegido"
    return value
