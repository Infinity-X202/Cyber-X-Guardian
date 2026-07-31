"""
Threat detector - correlates behavioral signals and classifies malware families.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Optional

from utils.risk import RiskLevel, SecurityEvent, ThreatType

logger = logging.getLogger(__name__)

# Heuristic keyword -> threat family mapping
FAMILY_PATTERNS: list[tuple[ThreatType, list[str], RiskLevel]] = [
    (ThreatType.RANSOMWARE, ["ransom", "encrypt", "decrypt", "bitcoin", ".locked", "wcry"], RiskLevel.CRITICAL),
    (ThreatType.KEYLOGGER, ["keylog", "keystroke", "getasynckeystate"], RiskLevel.HIGH),
    (ThreatType.SPYWARE, ["spyware", "stealer", "infostealer", "clipper"], RiskLevel.HIGH),
    (ThreatType.BACKDOOR, ["backdoor", "reverse_shell", "meterpreter", "beacon", "c2"], RiskLevel.CRITICAL),
    (ThreatType.WORM, ["worm", "autorun.inf", "spread"], RiskLevel.HIGH),
    (ThreatType.TROJAN, ["trojan", "dropper", "payload", "injector"], RiskLevel.HIGH),
]


class ThreatDetector:
    """Behavioral / heuristic threat classification."""

    def classify_text(self, text: str) -> tuple[ThreatType, RiskLevel, str]:
        lowered = (text or "").lower()
        for threat, keywords, risk in FAMILY_PATTERNS:
            hits = [k for k in keywords if k in lowered]
            if hits:
                return threat, risk, f"Matched indicators: {', '.join(hits)}"
        return ThreatType.MALWARE_GENERIC, RiskLevel.MEDIUM, "Generic suspicious indicators"

    def classify_event(self, event: SecurityEvent) -> SecurityEvent:
        """Enrich an event with refined threat type when possible."""
        blob = " ".join(
            filter(
                None,
                [
                    event.title,
                    event.reason,
                    event.process_name,
                    event.file_path,
                    event.process_path,
                    str(event.metadata),
                ],
            )
        )
        threat, risk, reason = self.classify_text(blob)
        # Only upgrade, never downgrade critical ransomware signals
        if event.threat_type == ThreatType.RANSOMWARE:
            return event
        if risk.score >= event.risk_level.score:
            event.threat_type = threat
            event.risk_level = risk
            if reason not in (event.reason or ""):
                event.reason = f"{event.reason}; {reason}" if event.reason else reason
        return event

    def analyze_pe_heuristics(self, path: str | Path) -> Optional[SecurityEvent]:
        """Lightweight PE / file heuristics without requiring full ML."""
        p = Path(path)
        if not p.is_file():
            return None

        reasons: list[str] = []
        risk = RiskLevel.LOW
        threat = ThreatType.MALWARE_GENERIC

        # Double extension
        name = p.name.lower()
        if re.search(r"\.(pdf|doc|docx|jpg|png|txt)\.(exe|scr|bat|cmd|ps1)$", name):
            reasons.append("Double extension masquerading as document/image")
            risk = RiskLevel.HIGH
            threat = ThreatType.TROJAN

        # Very new tiny executable in temp
        try:
            size = p.stat().st_size
            if size < 1024 and p.suffix.lower() in {".exe", ".dll", ".scr"}:
                reasons.append("Unusually small executable")
                risk = max(risk, RiskLevel.MEDIUM, key=lambda r: r.score)
        except OSError:
            pass

        # Entropy-ish check: high ratio of non-printable bytes in sample
        try:
            sample = p.read_bytes()[:8192]
            if sample:
                non_print = sum(1 for b in sample if b < 9 or (13 < b < 32) or b > 126)
                ratio = non_print / len(sample)
                if ratio > 0.85 and p.suffix.lower() in {".exe", ".dll"}:
                    reasons.append(f"High binary entropy sample ratio={ratio:.2f}")
                    risk = max(risk, RiskLevel.MEDIUM, key=lambda r: r.score)
        except OSError:
            pass

        if not reasons:
            return None

        return SecurityEvent(
            threat_type=threat,
            risk_level=risk,
            title=f"Heuristic alert: {p.name}",
            reason="; ".join(reasons),
            file_path=str(p),
            module="detector",
        )


detector = ThreatDetector()
