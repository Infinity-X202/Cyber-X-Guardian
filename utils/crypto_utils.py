"""Symmetric encryption helpers for quarantine storage."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet

import config


def generate_key() -> bytes:
    return Fernet.generate_key()


def get_or_create_key(key_file: Optional[Path] = None) -> bytes:
    path = key_file or config.QUARANTINE_KEY_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return path.read_bytes()
    key = generate_key()
    path.write_bytes(key)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return key


def encrypt_file(src: Path | str, dst: Path | str, key: Optional[bytes] = None) -> Path:
    key = key or get_or_create_key()
    fernet = Fernet(key)
    data = Path(src).read_bytes()
    encrypted = fernet.encrypt(data)
    dst_path = Path(dst)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    dst_path.write_bytes(encrypted)
    return dst_path


def decrypt_file(src: Path | str, dst: Path | str, key: Optional[bytes] = None) -> Path:
    key = key or get_or_create_key()
    fernet = Fernet(key)
    data = Path(src).read_bytes()
    decrypted = fernet.decrypt(data)
    dst_path = Path(dst)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    dst_path.write_bytes(decrypted)
    return dst_path
