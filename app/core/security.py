from datetime import datetime, timedelta, timezone
from typing import Any, Optional
import os
import bcrypt
import jwt
import base64
import hashlib
import uuid
from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import settings


def hash_password(password: str) -> str:
    """Genera un hash seguro para una contraseña en texto plano."""
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifica si la contraseña ingresada coincide con el hash almacenado."""
    if not plain_password or not hashed_password:
        return False

    try:
        # Aseguramos el formato de bytes para bcrypt
        password_bytes = plain_password.encode("utf-8")
        hash_bytes = hashed_password.encode("utf-8")
        
        return bcrypt.checkpw(password_bytes, hash_bytes)
    except Exception as e:
        # En entornos de desarrollo es recomendable loguear la excepción para depuración
        return False


def create_access_token(
    subject: str | Any,
    expires_delta: Optional[timedelta] = None,
    extra_claims: Optional[dict[str, Any]] = None,
) -> str:
    """Crea un JWT de acceso con tiempo de expiración y claims personalizados."""
    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    to_encode = dict(extra_claims or {})
    to_encode.update({
        "iat": now,
        "exp": expire,
        "sub": str(subject),
        "type": "access",
        "jti": uuid.uuid4().hex,
    })

    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_refresh_token(
    subject: str | Any,
    expires_delta: Optional[timedelta] = None,
) -> str:
    """Crea un JWT de refresh separado del token de acceso."""
    now = datetime.now(timezone.utc)
    expire = now + (
        expires_delta
        if expires_delta is not None
        else timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    )
    return jwt.encode(
        {
            "iat": now,
            "exp": expire,
            "sub": str(subject),
            "type": "refresh",
            "jti": uuid.uuid4().hex,
        },
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )


def decode_token(token: str) -> dict[str, Any]:
    """Decodifica y valida un token JWT."""
    return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])

def _get_secret_encryption_key() -> bytes:
    """Deriva una clave AES-256 del secreto raíz configurado para la aplicación."""
    return hashlib.sha256(settings.SECRET_KEY.encode()).digest()

def encrypt_secret(secret_text: str) -> str:
    """Cifra secretos nuevos con AES-256-GCM y un nonce aleatorio por valor."""
    if not secret_text:
        return ""
    nonce = os.urandom(12)
    ciphertext = AESGCM(_get_secret_encryption_key()).encrypt(
        nonce,
        secret_text.encode("utf-8"),
        None,
    )
    encoded = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return f"aes256gcm:{encoded}"

def decrypt_secret(encrypted_text: str) -> str:
    """Descifra AES-256-GCM y admite valores Fernet heredados para compatibilidad."""
    if not encrypted_text:
        return ""
    if not encrypted_text.startswith("aes256gcm:"):
        legacy_key = base64.urlsafe_b64encode(_get_secret_encryption_key())
        return Fernet(legacy_key).decrypt(
            encrypted_text.encode("utf-8")
        ).decode("utf-8")

    encoded_payload = encrypted_text.removeprefix("aes256gcm:")
    payload = base64.urlsafe_b64decode(encoded_payload.encode("ascii"))
    if len(payload) < 12 + 16:
        raise InvalidToken
    nonce, ciphertext = payload[:12], payload[12:]
    try:
        plaintext = AESGCM(_get_secret_encryption_key()).decrypt(
            nonce,
            ciphertext,
            None,
        )
    except (InvalidTag, ValueError) as exc:
        raise InvalidToken from exc
    return plaintext.decode("utf-8")