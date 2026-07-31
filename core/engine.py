"""
Core Engine — central orchestrator for Cyber X Guardian (V0.1).

Responsibilities:
* start / stop security services
* route events between modules (via EventManager)
* apply configuration
* persist and forward logs
* expose status to CLI / GUI
"""

from __future__ import annotations

import logging
from typing import Callable, Optional

from core.event_manager import (
    RiskLevel,
    SecurityEvent,
    ThreatType,
    event_manager,
)
from core.logger import security_logger, setup_logging
from core.monitor import SystemMonitor
from database import db

logger = logging.getLogger(__name__)

UIEventCallback = Callable[[SecurityEvent], None]


class GuardianEngine:
    """Facade used by CLI and GUI."""

    def __init__(self) -> None:
        setup_logging()
        self.monitor = SystemMonitor()
        self.network = None
        self.ransomware = None
        self.scanner = None
        self.response = None
        self.ai = None
        self.hardening = None
        self.reports = None
        self._ui_callback: Optional[UIEventCallback] = None
        self._started = False
        self._advanced_loaded = False

        event_manager.subscribe(self._on_event)

    def _ensure_advanced(self) -> None:
        """Lazy-load modules beyond V0.1 core so imports stay resilient."""
        if self._advanced_loaded:
            return
        try:
            from core.scanner import scanner
            from network.network_monitor import network_monitor
            from ransomware.behavior_monitor import ransomware_monitor
            from response.response_engine import response_engine
            from ai_assistant.assistant import ai_assistant
            from hardening.checker import hardening_checker
            from reports.generator import report_generator

            self.scanner = scanner
            self.network = network_monitor
            self.ransomware = ransomware_monitor
            self.response = response_engine
            self.ai = ai_assistant
            self.hardening = hardening_checker
            self.reports = report_generator
            self.ransomware.set_response_callback(self._on_ransomware)
            self._advanced_loaded = True
        except Exception:
            logger.exception("Advanced modules failed to load (core still works)")

    def set_ui_callback(self, callback: UIEventCallback) -> None:
        self._ui_callback = callback

    def set_confirm_callback(self, callback) -> None:
        self._ensure_advanced()
        if self.response:
            self.response.set_confirm_callback(callback)

    def start(self, *, full: bool = True) -> None:
        """
        Start protection services.

        Args:
            full: when True, also start network + ransomware monitors (if available).
        """
        if self._started:
            return
        self.monitor.start()
        if full:
            self._ensure_advanced()
            if self.network:
                self.network.start()
            if self.ransomware:
                self.ransomware.start()
        self._started = True
        logger.info("Cyber X Guardian engine started (full=%s)", full)
        event_manager.emit(
            type="SYSTEM",
            risk="info",
            description="Protection services started",
            module="engine",
            risk_score=0,
        )

    def stop(self) -> None:
        self.monitor.stop()
        if self.network:
            self.network.stop()
        if self.ransomware:
            self.ransomware.stop()
        self._started = False
        logger.info("Cyber X Guardian engine stopped")

    @property
    def is_running(self) -> bool:
        return self._started

    def security_score(self) -> int:
        """Host posture score 0–100 (higher is safer)."""
        counts = db.count_events_by_risk()
        penalty = (
            counts.get("critical", 0) * 15
            + counts.get("high", 0) * 8
            + counts.get("medium", 0) * 3
            + counts.get("low", 0) * 1
        )
        self._ensure_advanced()
        if self.hardening:
            try:
                for f in self.hardening.run_all():
                    if f.status == "fail":
                        penalty += 10
                    elif f.status == "warn":
                        penalty += 4
            except Exception:
                logger.debug("Hardening score contribution skipped", exc_info=True)
        return max(0, min(100, 100 - penalty))

    def status_summary(self) -> dict:
        return {
            "running": self._started,
            "score": self.security_score(),
            "threats": db.count_threats(),
            "events": len(db.get_recent_events(1000)),
            "quarantine": len(db.list_quarantine()),
            "scans": len(db.get_scans(20)),
            "monitor": self.monitor.is_running,
            "network": bool(self.network and self.network.is_running),
            "ransomware": bool(self.ransomware and self.ransomware.is_running),
            "version": __import__("config").APP_VERSION,
        }

    def list_processes(self) -> list[dict]:
        return self.monitor.list_processes()

    def export_events_json(self, path=None):
        return db.export_events_json(path)

    def _on_event(self, event: SecurityEvent) -> None:
        # Avoid re-logging the engine's own SYSTEM bootstrap forever loops
        if event.module == "engine" and event.event_type.value == "SYSTEM":
            security_logger.log_event(event)
            if self._ui_callback:
                self._ui_callback(event)
            return

        self._ensure_advanced()
        # Emergency scan findings must NEVER auto-quarantine via response engine.
        # Quarantine is explicit only (CLI --quarantine / GUI toggle).
        skip_auto = (
            event.module == "emergency_scanner"
            or (event.metadata or {}).get("no_auto_response")
        )
        if (
            not skip_auto
            and self.response
            and event.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
        ):
            actions = self.response.handle_event(event)
            if (
                actions
                and self.ai
                and self.reports
                and (
                    event.threat_type == ThreatType.RANSOMWARE
                    or event.risk_level == RiskLevel.CRITICAL
                )
            ):
                notes = self.ai.technical_report(event)
                self.reports.create_incident_report(event, ai_notes=notes)

        security_logger.log_event(event)

        if self._ui_callback:
            try:
                self._ui_callback(event)
            except Exception:
                logger.exception("UI callback failed")

    def _on_ransomware(self, event: SecurityEvent) -> None:
        logger.critical("Ransomware signal: %s", event.reason)


engine = GuardianEngine()
