"""
On-demand and scheduled file system scanner.
Orchestrates hash, YARA, IOC and heuristic engines.
"""

from __future__ import annotations

import logging
import uuid
from pathlib import Path
from typing import Callable, Iterable, Optional

import config
from core.detector import detector
from database import db
from utils.hash_utils import file_metadata, sha256_file
from utils.risk import RiskLevel, SecurityEvent, ThreatType
from utils.signature import get_file_signature

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[str, int, int], None]
EventCallback = Callable[[SecurityEvent], None]

SCAN_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".bat", ".cmd", ".ps1", ".vbs",
    ".js", ".msi", ".com", ".jar", ".py", ".sh", ".bin",
}


class Scanner:
    """Multi-engine file scanner."""

    def __init__(self) -> None:
        self._yara = None
        self._hash_checker = None
        self._cancelled = False

    def _lazy_engines(self) -> None:
        if self._yara is None:
            from malware_engine.yara_engine import YaraEngine
            self._yara = YaraEngine()
        if self._hash_checker is None:
            from malware_engine.hash_checker import HashChecker
            self._hash_checker = HashChecker()

    def cancel(self) -> None:
        self._cancelled = True

    def scan_path(
        self,
        target: str | Path,
        recursive: bool = True,
        on_progress: Optional[ProgressCallback] = None,
        on_threat: Optional[EventCallback] = None,
        scan_type: str = "quick",
    ) -> dict:
        """
        Scan a file or directory.
        Returns summary dict with scan_id, files_scanned, threats.
        """
        self._cancelled = False
        self._lazy_engines()
        scan_id = str(uuid.uuid4())
        db.create_scan(scan_id, scan_type)

        root = Path(target)
        threats: list[SecurityEvent] = []
        files_scanned = 0

        files = self._collect_files(root, recursive)
        total = len(files)

        for idx, file_path in enumerate(files, start=1):
            if self._cancelled:
                db.finish_scan(scan_id, files_scanned, len(threats), "Cancelled", "cancelled")
                return {
                    "scan_id": scan_id,
                    "files_scanned": files_scanned,
                    "threats": threats,
                    "status": "cancelled",
                }
            if on_progress:
                on_progress(str(file_path), idx, total)

            events = self.scan_file(file_path)
            files_scanned += 1
            for ev in events:
                threats.append(ev)
                db.insert_event(ev)
                if on_threat:
                    on_threat(ev)

        summary = f"Scanned {files_scanned} files, found {len(threats)} threats"
        db.finish_scan(scan_id, files_scanned, len(threats), summary)
        return {
            "scan_id": scan_id,
            "files_scanned": files_scanned,
            "threats": threats,
            "status": "completed",
            "summary": summary,
        }

    def scan_file(self, path: str | Path) -> list[SecurityEvent]:
        """Run all engines against a single file."""
        self._lazy_engines()
        p = Path(path)
        events: list[SecurityEvent] = []
        if not p.is_file():
            return events

        meta = file_metadata(p)
        sig = get_file_signature(p)

        # Hash / IOC
        for ev in self._hash_checker.check(p, meta.get("hash_sha256")):
            ev.digital_signature = sig
            events.append(detector.classify_event(ev))

        # YARA
        for ev in self._yara.scan(p):
            ev.digital_signature = sig
            events.append(detector.classify_event(ev))

        # Heuristics
        heur = detector.analyze_pe_heuristics(p)
        if heur:
            heur.file_hash = meta.get("hash_sha256")
            heur.digital_signature = sig
            events.append(detector.classify_event(heur))

        # Optional ML classifier
        try:
            from malware_engine.ml_classifier import ml_classifier

            ml_ev = ml_classifier.classify(p)
            if ml_ev:
                ml_ev.file_hash = meta.get("hash_sha256")
                ml_ev.digital_signature = sig
                events.append(detector.classify_event(ml_ev))
        except Exception:
            pass

        return events

    def _collect_files(self, root: Path, recursive: bool) -> list[Path]:
        if root.is_file():
            return [root]
        files: list[Path] = []
        if not root.is_dir():
            return files
        iterator: Iterable[Path] = root.rglob("*") if recursive else root.glob("*")
        for p in iterator:
            try:
                if p.is_file() and (p.suffix.lower() in SCAN_EXTENSIONS or not p.suffix):
                    # Skip huge files (>100MB) for responsiveness
                    if p.stat().st_size <= 100 * 1024 * 1024:
                        files.append(p)
            except OSError:
                continue
        return files


scanner = Scanner()
