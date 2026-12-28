from __future__ import annotations

import os
import secrets
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC: Final = b"CRYPT1"
SALT_SIZE: Final = 16
NONCE_SIZE: Final = 12
KEY_SIZE: Final = 32
PBKDF2_ITERATIONS: Final = 600_000


class DecryptionError(Exception):
    """Raised when encrypted data cannot be authenticated or decoded."""


def _derive_key(password: str, salt: bytes) -> bytes:
    if not password:
        raise ValueError("Password must not be empty")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(plaintext: bytes, password: str) -> bytes:
    """Encrypt bytes using AES-256-GCM and a password-derived key."""
    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    key = _derive_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return MAGIC + salt + nonce + ciphertext


def decrypt_bytes(encrypted: bytes, password: str) -> bytes:
    """Authenticate and decrypt bytes produced by encrypt_bytes."""
    header_size = len(MAGIC) + SALT_SIZE + NONCE_SIZE
    if len(encrypted) < header_size + 16:
        raise DecryptionError("Encrypted data is truncated or malformed")
    if encrypted[: len(MAGIC)] != MAGIC:
        raise DecryptionError("Invalid encrypted format")

    salt_start = len(MAGIC)
    nonce_start = salt_start + SALT_SIZE
    salt = encrypted[salt_start:nonce_start]
    nonce = encrypted[nonce_start:header_size]
    ciphertext = encrypted[header_size:]

    key = _derive_key(password, salt)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag as exc:
        raise DecryptionError(
            "Authentication failed: wrong password or corrupted data"
        ) from exc
