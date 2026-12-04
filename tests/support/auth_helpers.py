from datetime import timedelta
from typing import Any

from app.core.security import create_access_token


def create_test_token(
    subject: str,
    *,
    expires_delta: timedelta | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    return create_access_token(
        subject,
        expires_delta=expires_delta,
        extra_claims=extra_claims,
    )


def authorization_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def valid_auth_headers(
    subject: str,
    *,
    extra_claims: dict[str, Any] | None = None,
) -> dict[str, str]:
    return authorization_headers(
        create_test_token(subject, extra_claims=extra_claims)
    )


def expired_auth_headers(
    subject: str,
    *,
    extra_claims: dict[str, Any] | None = None,
) -> dict[str, str]:
    expired_token = create_test_token(
        subject,
        expires_delta=timedelta(seconds=-1),
        extra_claims=extra_claims,
    )
    return authorization_headers(expired_token)


def tampered_auth_headers(token: str) -> dict[str, str]:
    parts = token.split(".")
    if len(parts) != 3 or not parts[2]:
        raise ValueError("Expected a signed JWT with three non-empty parts.")

    signature = parts[2]
    replacement = "A" if signature[0] != "A" else "B"
    parts[2] = replacement + signature[1:]
    return authorization_headers(".".join(parts))
