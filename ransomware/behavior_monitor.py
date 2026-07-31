"""
Anti-ransomware behavioral monitor.

Detects mass file modifications, sudden renames, encryption-like activity
and unknown extension bursts, then triggers containment actions.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Deque, Optional

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

import config
from core import bus
from utils.hash_utils import sha256_file
from utils.risk import RiskLevel, SecurityEvent, ThreatType

logger = logging.getLogger(__name__)


class _RansomwareHandler(FileSystemEventHandler):
    def __init__(self, monitor: "RansomwareMonitor") -> None:
        super().__init__()
        self.monitor = monitor

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.monitor.record_change(event.src_path, "created")

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.monitor.record_change(event.src_path, "modified")

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.monitor.record_change(event.src_path, "renamed", getattr(event, "dest_path", None))

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.monitor.record_change(event.src_path, "deleted")


class RansomwareMonitor:
    """Sliding-window mass-change detector with auto-response hooks."""

    def __init__(self) -> None:
        self._running = False
        self._observer: Optional[Observer] = None
        self._events: Deque[tuple[float, str, str]] = deque()
        self._lock = threading.Lock()
        self._alerted_window = 0.0
        self._on_ransomware = None  # set by orchestrator

    def set_response_callback(self, callback) -> None:
        self._on_ransomware = callback

    def start(self, watch_paths: Optional[list[str]] = None) -> None:
        if self._running:
            return
        paths = watch_paths or [
            str(Path.home() / "Documents"),
            str(Path.home() / "Desktop"),
            str(Path.home() / "Downloads"),
            str(Path.home() / "Pictures"),
        ]
        paths = [p for p in paths if Path(p).exists()]
        if not paths:
            logger.warning("No paths available for ransomware monitoring")
            return

        handler = _RansomwareHandler(self)
        self._observer = Observer()
        for p in paths:
            try:
                self._observer.schedule(handler, p, recursive=True)
            except OSError as exc:
                logger.warning("Cannot watch %s for ransomware: %s", p, exc)
        self._observer.start()
        self._running = True
        logger.info("Ransomware monitor watching %d path(s)", len(paths))

    def stop(self) -> None:
        self._running = False
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=3)
            self._observer = None

    @property
    def is_running(self) -> bool:
        return self._running

    def _is_ignored(self, path: str) -> bool:
        """Ignore CXG runtime files and DB WAL noise to avoid false ransomware alerts."""
        if not path:
            return True
        lowered = path.lower().replace("/", "\\")
        ignore_markers = (
            str(config.BASE_DIR).lower().replace("/", "\\"),
            "security.db",
            "cxg.db",
            ".db-wal",
            ".db-shm",
            "\\data\\quarantine\\",
            "\\data\\logs\\",
            "\\data\\recovery_backups\\",
            "\\__pycache__\\",
        )
        # Always ignore our project tree + sqlite sidecars
        if any(m in lowered for m in ignore_markers[1:]):
            return True
        if lowered.startswith(ignore_markers[0]):
            return True
        return False

    def record_change(self, path: str, change_type: str, dest: Optional[str] = None) -> None:
        if self._is_ignored(path) or (dest and self._is_ignored(dest)):
            return
        now = time.time()
        with self._lock:
            self._events.append((now, path, change_type))
            # prune outside window
            cutoff = now - config.RANSOMWARE_TIME_WINDOW
            while self._events and self._events[0][0] < cutoff:
                self._events.popleft()

            # Extension burst detection
            ext = Path(dest or path).suffix.lower()
            unknown_ext = False
            if ext in config.RANSOMWARE_EXTENSIONS:
                unknown_ext = True

            count = len(self._events)
            rename_count = sum(1 for _, _, t in self._events if t == "renamed")

            triggered = (
                count >= config.RANSOMWARE_FILE_THRESHOLD
                or rename_count >= max(8, config.RANSOMWARE_FILE_THRESHOLD // 2)
                or unknown_ext
            )

            if not triggered:
                return
            # Debounce alerts (one per window)
            if now - self._alerted_window < config.RANSOMWARE_TIME_WINDOW:
                if not unknown_ext:
                    return
            self._alerted_window = now

        reason_parts = []
        if count >= config.RANSOMWARE_FILE_THRESHOLD:
            reason_parts.append(
                f"Mass file changes: {count} events in {config.RANSOMWARE_TIME_WINDOW}s"
            )
        if rename_count >= 8:
            reason_parts.append(f"Sudden renames: {rename_count}")
        if unknown_ext:
            reason_parts.append(f"Ransomware-like extension: {ext}")

        event = SecurityEvent(
            threat_type=ThreatType.RANSOMWARE,
            risk_level=RiskLevel.CRITICAL,
            title="Possible ransomware activity",
            reason="; ".join(reason_parts) or "Suspicious file encryption pattern",
            file_path=dest or path,
            file_hash=sha256_file(dest or path) if Path(dest or path).is_file() else None,
            module="ransomware",
            metadata={
                "window_events": count,
                "renames": rename_count,
                "change_type": change_type,
            },
        )
        bus.publish(event)

        if self._on_ransomware:
            try:
                self._on_ransomware(event)
            except Exception:
                logger.exception("Ransomware response callback failed")


ransomware_monitor = RansomwareMonitor()
