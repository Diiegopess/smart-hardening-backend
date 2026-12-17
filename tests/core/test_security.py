from datetime import timedelta

import jwt
import pytest
from cryptography.fernet import Fernet, InvalidToken

from app.core.security import (
    create_access_token,
    decode_token,
    decrypt_secret,
    encrypt_secret,
    hash_password,
    verify_password,
)


@pytest.mark.unit
def test_password_hash_is_salted_and_verifiable():
    first_hash = hash_password("Strong-test-password-123")
    second_hash = hash_password("Strong-test-password-123")

    assert first_hash != second_hash
    assert verify_password("Strong-test-password-123", first_hash)
    assert not verify_password("wrong-password", first_hash)
    assert not verify_password("", first_hash)


@pytest.mark.unit
@pytest.mark.parametrize("hashed_password", ["not-a-bcrypt-hash", ""])
def test_password_verification_rejects_malformed_or_empty_hash(hashed_password):
    assert not verify_password("some-password", hashed_password)


@pytest.mark.unit
def test_access_token_contains_subject_type_and_unique_identifier():
    token = create_access_token("user-123")

    claims = decode_token(token)

    assert claims["sub"] == "user-123"
    assert claims["type"] == "access"
    assert claims["jti"]
    assert claims["exp"] > claims["iat"]


@pytest.mark.unit
def test_access_token_rejects_expired_and_tampered_tokens():
    expired_token = create_access_token("user-123", expires_delta=timedelta(seconds=-1))
    token = create_access_token("user-123")
    header, payload, signature = token.split(".")
    tampered_signature = ("a" if signature[0] != "a" else "b") + signature[1:]
    tampered_token = f"{header}.{payload}.{tampered_signature}"

    with pytest.raises(jwt.ExpiredSignatureError):
        decode_token(expired_token)
    with pytest.raises(jwt.InvalidTokenError):
        decode_token(tampered_token)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("reserved_claim", "override_value"),
    [
        ("sub", "attacker"),
        ("type", "refresh"),
        ("jti", "fixed-id"),
    ],
)
def test_access_token_extra_claims_cannot_replace_reserved_claims(
    reserved_claim,
    override_value,
):
    token = create_access_token(
        "user-123",
        extra_claims={reserved_claim: override_value},
    )

    claims = decode_token(token)

    if reserved_claim == "sub":
        assert claims["sub"] == "user-123"
    elif reserved_claim == "type":
        assert claims["type"] == "access"
    else:
        assert claims["jti"] != override_value


@pytest.mark.unit
def test_secret_encryption_round_trips_and_is_not_plaintext():
    secret = "integration-api-token"

    encrypted = encrypt_secret(secret)

    assert encrypted != secret
    assert encrypted.startswith("aes256gcm:")
    assert decrypt_secret(encrypted) == secret


@pytest.mark.unit
def test_legacy_fernet_secret_remains_decryptable():
    import base64
    import hashlib

    from app.core.config import settings

    key = base64.urlsafe_b64encode(
        hashlib.sha256(settings.SECRET_KEY.encode()).digest()
    )
    legacy_encrypted = Fernet(key).encrypt(b"legacy-api-token").decode("ascii")

    assert decrypt_secret(legacy_encrypted) == "legacy-api-token"


@pytest.mark.unit
@pytest.mark.parametrize("secret", ["", None])
def test_empty_secret_round_trips_as_empty_string(secret):
    assert encrypt_secret(secret) == ""
    assert decrypt_secret(secret) == ""


@pytest.mark.unit
def test_secret_decryption_rejects_invalid_ciphertext():
    with pytest.raises(InvalidToken):
        decrypt_secret("not-a-valid-fernet-token")
