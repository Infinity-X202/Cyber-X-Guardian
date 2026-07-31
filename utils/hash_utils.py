"""File hashing and metadata helpers."""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


def sha256_file(path: str | Path, chunk_size: int = 65536) -> Optional[str]:
    """Compute SHA-256 of a file. Returns None on failure."""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_metadata(path: str | Path) -> dict[str, Any]:
    """Collect basic file metadata for analysis."""
    p = Path(path)
    meta: dict[str, Any] = {
        "path": str(p),
        "exists": p.exists(),
        "name": p.name,
        "suffix": p.suffix.lower(),
        "hash_sha256": None,
        "size": None,
        "created": None,
        "modified": None,
        "is_executable": False,
    }
    if not p.exists() or not p.is_file():
        return meta

    try:
        st = p.stat()
        meta["size"] = st.st_size
        meta["created"] = datetime.fromtimestamp(st.st_ctime, tz=timezone.utc).isoformat()
        meta["modified"] = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
        meta["hash_sha256"] = sha256_file(p)
        # Heuristic: executable extensions / Unix execute bit
        exec_ext = {".exe", ".dll", ".sys", ".scr", ".bat", ".cmd", ".ps1", ".msi", ".com"}
        meta["is_executable"] = p.suffix.lower() in exec_ext or os.access(p, os.X_OK)
    except (OSError, PermissionError):
        pass
    return meta
