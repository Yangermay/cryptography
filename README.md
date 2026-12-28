# Secure File Encryption

A small, practical Python project that encrypts files with **AES-256-GCM** and
derives the encryption key from a password with **PBKDF2-HMAC-SHA256**.

## Features

- Authenticated encryption (confidentiality, integrity, and tamper detection)
- 256-bit AES key
- Unique random 128-bit salt and 96-bit nonce per encryption
- PBKDF2 with 600,000 SHA-256 iterations
- Password input hidden through `getpass`
- CLI and reusable Python library

## Format

An encrypted file contains:

```text
"CRYPT1" (6 bytes) | 16-byte salt | 12-byte nonce | AES-GCM ciphertext + 16-byte tag
```

The password is never stored. The random salt prevents the same password from
producing the same key, and the random nonce prevents identical plaintext files
from producing identical ciphertext.

## Setup

```powershell
py -m venv .venv
& .\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

## Usage

Encrypt a file:

```powershell
secure-crypt encrypt plain.txt encrypted.bin
```

Decrypt a file:

```powershell
secure-crypt decrypt encrypted.bin plain-restored.txt
```

You can also use the library:

```python
from secure_crypt import decrypt_bytes, encrypt_bytes

encrypted = encrypt_bytes(b"secret", "use a strong unique password")
plaintext = decrypt_bytes(encrypted, "use a strong unique password")
```

## Tests

```powershell
python -m pytest
```

## Security notes

- Use a long, unique password (preferably a passphrase).
- AES-GCM authentication fails with the wrong password or modified ciphertext.
- A failed test or corrupted file does not mean the original plaintext can be
  recovered.
- This project is an educational implementation, not a replacement for
  reviewed backup, key-management, or disaster-recovery systems.
