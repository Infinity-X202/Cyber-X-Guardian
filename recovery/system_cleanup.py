"""
Safe system cleanup — temp files / caches only (V0.3 wizard with preview).

Never deletes Windows system files, drivers, or installed programs without
explicit confirmation. Destructive actions require ``confirm=True``.
"""

from __future__ import annotations

import logging
import os
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Optional

import config
from recovery.models import Finding, is_protected_path

logger = logging.getLogger(__name__)


@dataclass
class CleanupItem:
    path: str
    size: int
    age_hours: float
    root: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CleanupPreview:
    items: list[CleanupItem] = field(default_factory=list)
    total_files: int = 0
    total_bytes: int = 0
    skipped: int = 0

    def to_dict(self) -> dict:
        return {
            "total_files": self.total_files,
            "total_bytes": self.total_bytes,
            "skipped": self.skipped,
            "items": [i.to_dict() for i in self.items],
        }


@dataclass
class CleanupResult:
    deleted_files: int = 0
    freed_bytes: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


class SystemCleanup:
    """Safe cleanup of user temp / cache locations with preview wizard."""

    def __init__(self) -> None:
        roots = [
            Path(tempfile.gettempdir()),
            Path(os.environ.get("TEMP", "")),
            Path(os.environ.get("TMP", "")),
        ]
        if config.IS_WINDOWS:
            local = Path(os.environ.get("LOCALAPPDATA", ""))
            if local:
                roots.append(local / "Temp")
                roots.append(local / "Microsoft" / "Windows" / "INetCache")
        else:
            roots.append(Path.home() / ".cache")

        seen: set[str] = set()
        self.SAFE_TEMP_ROOTS: list[Path] = []
        for r in roots:
            if not r or not str(r):
                continue
            try:
                key = str(r.resolve()) if r.exists() else str(r)
            except OSError:
                key = str(r)
            if key in seen:
                continue
            seen.add(key)
            if r.exists():
                self.SAFE_TEMP_ROOTS.append(r)

    def health_findings(self) -> list[Finding]:
        findings: list[Finding] = []
        try:
            import shutil as sh

            usage = sh.disk_usage(str(Path.home().anchor if config.IS_WINDOWS else "/"))
            free_pct = (usage.free / usage.total) * 100 if usage.total else 100
            if free_pct < 10:
                findings.append(
                    Finding(
                        category="health",
                        name="Low disk space",
                        path=str(Path.home().anchor if config.IS_WINDOWS else "/"),
                        reason=f"Only {free_pct:.1f}% free disk space",
                        risk="HIGH",
                        risk_score=75,
                        recommended_action="Run Cleanup Wizard",
                    )
                )
            elif free_pct < 20:
                findings.append(
                    Finding(
                        category="health",
                        name="Disk space warning",
                        path=str(Path.home().anchor if config.IS_WINDOWS else "/"),
                        reason=f"{free_pct:.1f}% free disk space",
                        risk="MEDIUM",
                        risk_score=40,
                        recommended_action="Consider Cleanup Wizard",
                    )
                )
        except OSError:
            pass

        preview = self.preview(max_age_hours=72, limit=500)
        if preview.total_bytes > 200 * 1024 * 1024:
            findings.append(
                Finding(
                    category="cleanup",
                    name="Temp / cache reclaimable",
                    path=str(self.SAFE_TEMP_ROOTS[0]) if self.SAFE_TEMP_ROOTS else "",
                    reason=(
                        f"{preview.total_files} file (~{preview.total_bytes // (1024*1024)} MB) "
                        "eliminabili in sicurezza"
                    ),
                    risk="LOW",
                    risk_score=25,
                    recommended_action="Cleanup Wizard (anteprima)",
                )
            )
        return findings

    def preview(
        self,
        *,
        max_age_hours: int = 72,
        limit: int = 500,
    ) -> CleanupPreview:
        """Non-destructive preview of deletable temp/cache files."""
        preview = CleanupPreview()
        cutoff = time.time() - max_age_hours * 3600
        now = time.time()

        for root in self.SAFE_TEMP_ROOTS:
            # depth-limited walk for responsiveness
            try:
                candidates = list(root.glob("*"))
                for child in list(root.glob("*")):
                    if child.is_dir():
                        try:
                            candidates.extend(child.glob("*"))
                        except OSError:
                            continue
            except OSError:
                continue

            for p in candidates:
                if preview.total_files >= limit:
                    break
                try:
                    if not p.is_file():
                        continue
                    if not self._is_safe_to_delete(p):
                        preview.skipped += 1
                        continue
                    st = p.stat()
                    if st.st_mtime > cutoff:
                        continue
                    age_h = max(0.0, (now - st.st_mtime) / 3600.0)
                    item = CleanupItem(
                        path=str(p),
                        size=st.st_size,
                        age_hours=round(age_h, 1),
                        root=str(root),
                    )
                    preview.items.append(item)
                    preview.total_files += 1
                    preview.total_bytes += st.st_size
                except OSError:
                    preview.skipped += 1
        return preview

    def apply(
        self,
        paths: Optional[Iterable[str]] = None,
        *,
        confirm: bool = False,
        max_age_hours: int = 72,
    ) -> CleanupResult:
        """
        Delete previewed / selected files only.

        If ``paths`` is None, deletes the full preview set for max_age_hours.
        """
        result = CleanupResult()
        if not confirm:
            result.errors.append("Cleanup aborted: confirm=False (safety lock)")
            return result

        if paths is None:
            targets = [i.path for i in self.preview(max_age_hours=max_age_hours).items]
        else:
            targets = list(paths)

        for raw in targets:
            p = Path(raw)
            try:
                if not p.is_file():
                    result.skipped += 1
                    continue
                if not self._is_safe_to_delete(p):
                    result.skipped += 1
                    continue
                # Ensure still under a safe root
                if not self._under_safe_root(p):
                    result.skipped += 1
                    result.errors.append(f"Outside safe roots: {p}")
                    continue
                size = p.stat().st_size
                p.unlink(missing_ok=True)
                result.deleted_files += 1
                result.freed_bytes += size
            except OSError as exc:
                result.errors.append(f"{p}: {exc}")

        logger.info(
            "Cleanup wizard removed %s files (%s bytes)",
            result.deleted_files,
            result.freed_bytes,
        )
        return result

    def cleanup_temps(self, *, confirm: bool = False, max_age_hours: int = 72) -> CleanupResult:
        """Backward-compatible API → wizard apply."""
        return self.apply(confirm=confirm, max_age_hours=max_age_hours)

    def _is_safe_to_delete(self, path: Path) -> bool:
        lowered = str(path).lower()
        if is_protected_path(str(path)) and "temp" not in lowered and "inetcache" not in lowered and ".cache" not in lowered:
            return False
        if path.suffix.lower() in {".sys", ".drv"}:
            return False
        # Never delete CXG runtime
        if str(config.BASE_DIR).lower() in lowered:
            return False
        if path.name.lower().endswith((".db", ".db-wal", ".db-shm", ".cxg")):
            return False
        return True

    def _under_safe_root(self, path: Path) -> bool:
        try:
            resolved = path.resolve()
        except OSError:
            resolved = path
        for root in self.SAFE_TEMP_ROOTS:
            try:
                resolved.relative_to(root.resolve())
                return True
            except (ValueError, OSError):
                continue
        return False


# singleton used by emergency scanner
system_cleanup = SystemCleanup()
