import pytest

from secure_crypt.crypto import DecryptionError, decrypt_bytes, encrypt_bytes


def test_encrypt_decrypt_round_trip():
    plaintext = b"Confidential cryptography demo"
    encrypted = encrypt_bytes(plaintext, "correct horse battery staple")
    assert decrypt_bytes(encrypted, "correct horse battery staple") == plaintext


def test_same_plaintext_uses_random_salt_and_nonce():
    plaintext = b"same plaintext"
    first = encrypt_bytes(plaintext, "strong password")
    second = encrypt_bytes(plaintext, "strong password")
    assert first != second


def test_wrong_password_fails_authentication():
    encrypted = encrypt_bytes(b"secret", "strong password")
    with pytest.raises(DecryptionError, match="Authentication failed"):
        decrypt_bytes(encrypted, "wrong password")


def test_modified_ciphertext_fails_authentication():
    encrypted = bytearray(encrypt_bytes(b"secret", "strong password"))
    encrypted[-1] ^= 1
    with pytest.raises(DecryptionError, match="Authentication failed"):
        decrypt_bytes(bytes(encrypted), "strong password")


def test_truncated_or_invalid_data_is_rejected():
    with pytest.raises(DecryptionError, match="truncated"):
        decrypt_bytes(b"short", "password")
    with pytest.raises(DecryptionError, match="(?i)invalid.*format"):
        decrypt_bytes(b"NOTCRYPT" + bytes(46), "password")
