"""
Core logging subsystem for Cyber X Guardian.

Provides:
* Application rotating file + console logs
* Security event JSONL audit trail
* Integration helper used by the Core Engine
"""

from __future__ import annotations

import json
import logging
from logging.handlers import RotatingFileHandler
from typing import TYPE_CHECKING, Optional

import config

if TYPE_CHECKING:
    from core.event_manager import SecurityEvent

_configured = False


def setup_logging(level: Optional[str] = None) -> None:
    """Configure root logger once (idempotent)."""
    global _configured
    if _configured:
        return

    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger()
    root.setLevel(getattr(logging, (level or config.LOG_LEVEL).upper(), logging.INFO))

    fmt = logging.Formatter(
        "%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    if not any(isinstance(h, logging.StreamHandler) and not isinstance(h, RotatingFileHandler) for h in root.handlers):
        console = logging.StreamHandler()
        console.setFormatter(fmt)
        root.addHandler(console)

    app_log = config.LOG_DIR / "cxg_app.log"
    if not any(isinstance(h, RotatingFileHandler) and getattr(h, "baseFilename", "").endswith("cxg_app.log") for h in root.handlers):
        file_handler = RotatingFileHandler(
            app_log,
            maxBytes=config.LOG_MAX_BYTES,
            backupCount=config.LOG_BACKUP_COUNT,
            encoding="utf-8",
        )
        file_handler.setFormatter(fmt)
        root.addHandler(file_handler)

    sec = logging.getLogger("security_events")
    sec.setLevel(logging.INFO)
    sec.propagate = False
    if not sec.handlers:
        sec_handler = RotatingFileHandler(
            config.SECURITY_LOG_FILE,
            maxBytes=config.LOG_MAX_BYTES,
            backupCount=config.LOG_BACKUP_COUNT,
            encoding="utf-8",
        )
        sec_handler.setFormatter(logging.Formatter("%(message)s"))
        sec.addHandler(sec_handler)

    _configured = True
    logging.getLogger(__name__).info(
        "%s v%s logging initialized", config.APP_NAME, config.APP_VERSION
    )


class SecurityLogger:
    """Persists events to SQLite + JSONL security log."""

    def __init__(self) -> None:
        self._sec = logging.getLogger("security_events")
        self._app = logging.getLogger("cxg.security")

    def log_event(self, event: "SecurityEvent") -> None:
        from database import db

        db.insert_event(event)
        self._sec.info(json.dumps(event.to_dict(), ensure_ascii=False))

        level = {
            "info": logging.INFO,
            "low": logging.INFO,
            "medium": logging.WARNING,
            "high": logging.ERROR,
            "critical": logging.CRITICAL,
        }.get(event.risk_level.value, logging.INFO)

        self._app.log(
            level,
            "[%s/%s score=%s] %s — %s",
            event.event_type.value,
            event.risk_level.value.upper(),
            event.risk_score,
            event.title,
            event.reason or event.description,
        )


# Lazy singleton
security_logger = SecurityLogger()
