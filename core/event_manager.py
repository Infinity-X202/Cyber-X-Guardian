"""
Security event model and publish/subscribe Event Manager.

Canonical event shape (V0.1)::

    SecurityEvent(type="PROCESS", risk="HIGH", description="Suspicious executable")

Extended fields (path, pid, signature, score, …) support EDR correlation.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

EventCallback = Callable[["SecurityEvent"], None]


class RiskLevel(str, Enum):
    """Normalized risk labels used across the platform."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def score(self) -> int:
        return {
            RiskLevel.INFO: 0,
            RiskLevel.LOW: 25,
            RiskLevel.MEDIUM: 50,
            RiskLevel.HIGH: 75,
            RiskLevel.CRITICAL: 100,
        }[self]

    @property
    def color(self) -> str:
        return {
            RiskLevel.INFO: "#5B8DEF",
            RiskLevel.LOW: "#3DDC97",
            RiskLevel.MEDIUM: "#F5A623",
            RiskLevel.HIGH: "#E85D4C",
            RiskLevel.CRITICAL: "#C41E3A",
        }[self]

    @classmethod
    def from_score(cls, score: int) -> "RiskLevel":
        """Map numeric 0–100 score to band (LOW / MEDIUM / HIGH)."""
        import config

        if score <= 0:
            return cls.INFO
        if score <= config.RISK_BAND_LOW_MAX:
            return cls.LOW
        if score <= config.RISK_BAND_MEDIUM_MAX:
            return cls.MEDIUM
        if score >= 95:
            return cls.CRITICAL
        return cls.HIGH

    @classmethod
    def parse(cls, value: str | "RiskLevel") -> "RiskLevel":
        if isinstance(value, cls):
            return value
        return cls(str(value).lower())


class EventType(str, Enum):
    """High-level event categories (V0.1 API `type=`)."""

    PROCESS = "PROCESS"
    FILE = "FILE"
    NETWORK = "NETWORK"
    RANSOMWARE = "RANSOMWARE"
    SCAN = "SCAN"
    HARDENING = "HARDENING"
    SYSTEM = "SYSTEM"
    POWERSHELL = "POWERSHELL"
    REGISTRY = "REGISTRY"
    SERVICE = "SERVICE"
    STARTUP = "STARTUP"
    QUARANTINE = "QUARANTINE"
    RESPONSE = "RESPONSE"


class ThreatType(str, Enum):
    """Fine-grained threat taxonomy."""

    SUSPICIOUS_PROCESS = "suspicious_process"
    ANOMALOUS_RESOURCE = "anomalous_resource"
    FILE_MODIFICATION = "file_modification"
    STARTUP_CHANGE = "startup_change"
    SUSPICIOUS_SERVICE = "suspicious_service"
    POWERSHELL_ACTIVITY = "powershell_activity"
    REGISTRY_CHANGE = "registry_change"
    TROJAN = "trojan"
    SPYWARE = "spyware"
    KEYLOGGER = "keylogger"
    BACKDOOR = "backdoor"
    WORM = "worm"
    RANSOMWARE = "ransomware"
    MALWARE_GENERIC = "malware_generic"
    NETWORK_THREAT = "network_threat"
    SUSPICIOUS_DNS = "suspicious_dns"
    OPEN_PORT = "open_port"
    HARDENING_ISSUE = "hardening_issue"
    IOC_MATCH = "ioc_match"
    YARA_MATCH = "yara_match"
    HASH_MATCH = "hash_match"
    BEHAVIORAL = "behavioral"


_EVENT_TYPE_TO_THREAT = {
    EventType.PROCESS: ThreatType.SUSPICIOUS_PROCESS,
    EventType.FILE: ThreatType.FILE_MODIFICATION,
    EventType.NETWORK: ThreatType.NETWORK_THREAT,
    EventType.RANSOMWARE: ThreatType.RANSOMWARE,
    EventType.POWERSHELL: ThreatType.POWERSHELL_ACTIVITY,
    EventType.REGISTRY: ThreatType.REGISTRY_CHANGE,
    EventType.SERVICE: ThreatType.SUSPICIOUS_SERVICE,
    EventType.STARTUP: ThreatType.STARTUP_CHANGE,
    EventType.HARDENING: ThreatType.HARDENING_ISSUE,
    EventType.SCAN: ThreatType.BEHAVIORAL,
    EventType.SYSTEM: ThreatType.BEHAVIORAL,
    EventType.QUARANTINE: ThreatType.BEHAVIORAL,
    EventType.RESPONSE: ThreatType.BEHAVIORAL,
}


class SecurityEvent:
    """
    Canonical security event.

    Minimal construction (spec)::

        SecurityEvent(type="PROCESS", risk="HIGH", description="Suspicious executable")
    """

    def __init__(self, **kwargs: Any) -> None:
        # Map V0.1 shorthand
        if "type" in kwargs and "event_type" not in kwargs:
            raw = kwargs.pop("type")
            kwargs["event_type"] = (
                raw if isinstance(raw, EventType) else EventType(str(raw).upper())
            )
        if "risk" in kwargs and "risk_level" not in kwargs:
            kwargs["risk_level"] = RiskLevel.parse(kwargs.pop("risk"))
        if "description" in kwargs and not kwargs.get("reason"):
            desc = kwargs.get("description", "")
            kwargs.setdefault("reason", desc)
            kwargs.setdefault("title", kwargs.get("title") or desc[:80])

        # Defaults for dataclass fields
        defaults = {
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": EventType.SYSTEM,
            "threat_type": ThreatType.BEHAVIORAL,
            "risk_level": RiskLevel.INFO,
            "risk_score": 0,
            "title": "",
            "description": "",
            "reason": "",
            "process_name": None,
            "process_pid": None,
            "process_path": None,
            "file_path": None,
            "file_hash": None,
            "digital_signature": None,
            "remote_ip": None,
            "remote_port": None,
            "action_taken": None,
            "score_breakdown": [],
            "metadata": {},
            "module": "core",
        }
        defaults.update(kwargs)

        if isinstance(defaults["event_type"], str):
            defaults["event_type"] = EventType(defaults["event_type"].upper())
        if isinstance(defaults["risk_level"], str):
            defaults["risk_level"] = RiskLevel.parse(defaults["risk_level"])
        if isinstance(defaults["threat_type"], str):
            defaults["threat_type"] = ThreatType(defaults["threat_type"])

        # Infer threat_type from event_type when still default
        if defaults["threat_type"] == ThreatType.BEHAVIORAL:
            defaults["threat_type"] = _EVENT_TYPE_TO_THREAT.get(
                defaults["event_type"], ThreatType.BEHAVIORAL
            )

        if not defaults["description"] and defaults["reason"]:
            defaults["description"] = defaults["reason"]
        if not defaults["reason"] and defaults["description"]:
            defaults["reason"] = defaults["description"]
        if not defaults["title"]:
            defaults["title"] = (defaults["description"] or defaults["event_type"].value)[:80]

        for key, value in defaults.items():
            setattr(self, key, value)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "type": self.event_type.value,
            "event_type": self.event_type.value,
            "threat_type": self.threat_type.value,
            "risk": self.risk_level.value,
            "risk_level": self.risk_level.value,
            "risk_score": self.risk_score,
            "title": self.title,
            "description": self.description or self.reason,
            "reason": self.reason,
            "process": self.process_name,
            "process_name": self.process_name,
            "process_pid": self.process_pid,
            "path": self.process_path or self.file_path,
            "process_path": self.process_path,
            "file_path": self.file_path,
            "file_hash": self.file_hash,
            "digital_signature": self.digital_signature,
            "remote_ip": self.remote_ip,
            "remote_port": self.remote_port,
            "action": self.action_taken,
            "action_taken": self.action_taken,
            "score_breakdown": list(self.score_breakdown),
            "metadata": dict(self.metadata or {}),
            "module": self.module,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SecurityEvent":
        payload = dict(data)
        # Normalize keys from DB / JSON exports
        if "type" in payload and "event_type" not in payload:
            payload["event_type"] = payload["type"]
        if "risk" in payload and "risk_level" not in payload:
            payload["risk_level"] = payload["risk"]
        if "process" in payload and "process_name" not in payload:
            payload["process_name"] = payload["process"]
        if "path" in payload and "process_path" not in payload and "file_path" not in payload:
            payload["process_path"] = payload["path"]
        if "action" in payload and "action_taken" not in payload:
            payload["action_taken"] = payload["action"]
        if "description" in payload and "reason" not in payload:
            payload["reason"] = payload["description"]
        allowed = {
            "event_id", "timestamp", "event_type", "threat_type", "risk_level",
            "risk_score", "title", "description", "reason", "process_name",
            "process_pid", "process_path", "file_path", "file_hash",
            "digital_signature", "remote_ip", "remote_port", "action_taken",
            "score_breakdown", "metadata", "module",
        }
        return cls(**{k: v for k, v in payload.items() if k in allowed})


class EventManager:
    """
    Thread-safe event bus.

    Modules publish SecurityEvent instances; the Core Engine and UI subscribe.
    """

    def __init__(self, history_limit: int = 500) -> None:
        self._subscribers: dict[str, list[EventCallback]] = defaultdict(list)
        self._global: list[EventCallback] = []
        self._lock = threading.RLock()
        self._history: list[SecurityEvent] = []
        self._history_limit = history_limit

    def subscribe(
        self,
        callback: EventCallback,
        event_type: Optional[str] = None,
    ) -> None:
        with self._lock:
            if event_type:
                self._subscribers[str(event_type).upper()].append(callback)
            else:
                self._global.append(callback)

    def unsubscribe(
        self,
        callback: EventCallback,
        event_type: Optional[str] = None,
    ) -> None:
        with self._lock:
            target = (
                self._subscribers[str(event_type).upper()]
                if event_type
                else self._global
            )
            if callback in target:
                target.remove(callback)

    def publish(self, event: SecurityEvent) -> None:
        with self._lock:
            self._history.append(event)
            if len(self._history) > self._history_limit:
                self._history = self._history[-self._history_limit :]
            callbacks = list(self._global)
            callbacks.extend(self._subscribers.get(event.event_type.value, []))

        for cb in callbacks:
            try:
                cb(event)
            except Exception:
                logger.exception("Event subscriber failed for %s", event.event_id)

    def emit(
        self,
        type: str,
        risk: str,
        description: str,
        **kwargs: Any,
    ) -> SecurityEvent:
        """Convenience helper matching the V0.1 API example."""
        event = SecurityEvent(type=type, risk=risk, description=description, **kwargs)
        self.publish(event)
        return event

    def recent(self, limit: int = 50) -> list[SecurityEvent]:
        with self._lock:
            return list(self._history[-limit:])

    def clear_history(self) -> None:
        with self._lock:
            self._history.clear()


# Global singleton (imported as `bus` for backward compatibility)
event_manager = EventManager()
bus = event_manager
