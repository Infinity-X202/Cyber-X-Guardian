"""
Digital signature inspection (Windows Authenticode best-effort).
On Linux returns platform-appropriate stub information.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path
from typing import Optional


def get_file_signature(path: str | Path) -> Optional[str]:
    """
    Attempt to retrieve digital signature / signer info.
    Returns a human-readable string or None if unsigned / unavailable.
    """
    p = Path(path)
    if not p.exists() or not p.is_file():
        return None

    if sys.platform == "win32":
        return _windows_signature(p)
    return _linux_signature(p)


def _windows_signature(path: Path) -> Optional[str]:
    """Use PowerShell Get-AuthenticodeSignature when available."""
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        return None
    script = (
        f"$s = Get-AuthenticodeSignature -FilePath '{path}'; "
        "if ($s.Status -eq 'Valid') { "
        "  $s.SignerCertificate.Subject "
        "} elseif ($s.Status) { "
        "  \"UNSIGNED:$($s.Status)\" "
        "} else { '' }"
    )
    try:
        result = subprocess.run(
            [ps, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            timeout=8,
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
        )
        out = (result.stdout or "").strip()
        if not out:
            return None
        if out.startswith("UNSIGNED:"):
            return out
        return f"Signed: {out}"
    except (subprocess.SubprocessError, OSError):
        return None


def _linux_signature(path: Path) -> Optional[str]:
    """Check for detached signatures or package ownership (best-effort)."""
    if path.with_suffix(path.suffix + ".sig").exists() or Path(str(path) + ".asc").exists():
        return "Detached signature present"
    # dpkg / rpm ownership hint
    for cmd in (
        ["dpkg", "-S", str(path)],
        ["rpm", "-qf", str(path)],
    ):
        if not shutil.which(cmd[0]):
            continue
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if result.returncode == 0 and result.stdout.strip():
                return f"Package: {result.stdout.strip().splitlines()[0]}"
        except (subprocess.SubprocessError, OSError):
            continue
    return None
