from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from .crypto import DecryptionError, decrypt_bytes, encrypt_bytes


def _read_password() -> str:
    password = getpass.getpass("Password: ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        raise ValueError("Passwords do not match")
    return password


def _process_file(input_path: Path, output_path: Path, decrypt: bool) -> None:
    if not input_path.is_file():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    if decrypt:
        password = getpass.getpass("Password: ")
        result = decrypt_bytes(input_path.read_bytes(), password)
    else:
        password = _read_password()
        result = encrypt_bytes(input_path.read_bytes(), password)

    output_path.write_bytes(result)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Encrypt or decrypt a file with AES-256-GCM."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    encrypt_parser = subparsers.add_parser("encrypt", help="Encrypt a file")
    encrypt_parser.add_argument("input", type=Path)
    encrypt_parser.add_argument("output", type=Path)

    decrypt_parser = subparsers.add_parser("decrypt", help="Decrypt a file")
    decrypt_parser.add_argument("input", type=Path)
    decrypt_parser.add_argument("output", type=Path)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        _process_file(
            args.input,
            args.output,
            decrypt=args.command == "decrypt",
        )
    except (ValueError, DecryptionError, FileNotFoundError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"{args.command.capitalize()}ed file written to: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
