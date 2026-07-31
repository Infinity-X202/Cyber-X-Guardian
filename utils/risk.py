"""
Compatibility shim — prefer ``core.event_manager``.
"""

from core.event_manager import RiskLevel, SecurityEvent, ThreatType, EventType

__all__ = ["RiskLevel", "SecurityEvent", "ThreatType", "EventType"]
