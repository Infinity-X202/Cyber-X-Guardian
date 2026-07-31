"""
Process / file risk scoring engine (V0.1).

Scoring model::

    Unsigned executable     +30
    Temp folder             +20
    High CPU                +10
    Unknown location        +20
    Suspicious name         +35  (extra)
    High RAM                +10  (extra)
    Masquerade name         +25  (extra)

Bands:
    0–30   LOW
    31–70  MEDIUM
    71–100 HIGH  (≥95 may surface as CRITICAL)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import config
from core.event_manager import RiskLevel


@dataclass
class RiskAssessment:
    """Result of a risk score calculation."""

    score: int
    level: RiskLevel
    factors: list[str] = field(default_factory=list)

    @property
    def risk(self) -> str:
        return self.level.value.upper()


def score_to_level(score: int) -> RiskLevel:
    """Convert numeric score to RiskLevel band."""
    return RiskLevel.from_score(max(0, min(100, int(score))))


def is_temp_path(path: str) -> bool:
    if not path:
        return False
    lowered = path.lower()
    for sus in config.SUSPICIOUS_PATHS:
        if sus and sus.lower() in lowered:
            return True
    return False


def is_trusted_path(path: str) -> bool:
    if not path:
        return False
    lowered = path.lower().replace("/", "\\") if config.IS_WINDOWS else path.lower()
    for prefix in config.TRUSTED_PATH_PREFIXES:
        p = prefix.replace("/", "\\") if config.IS_WINDOWS else prefix
        if lowered.startswith(p):
            return True
    return False


def is_unsigned(signature: Optional[str]) -> bool:
    if not signature:
        return True
    s = str(signature)
    if s == "Skipped":
        return False
    return s.upper().startswith("UNSIGNED")


def looks_like_masquerade(name: str) -> bool:
    n = (name or "").lower()
    decoys = ("chrome_update", "svch0st", "expl0rer", "csrsss", "winlogon_")
    if any(d in n for d in decoys):
        return True
    # Double extension document/image → executable (not versioned installers)
    import re
    if re.search(r"\.(pdf|doc|docx|jpg|png|txt|mp3)\.(exe|scr|bat|cmd|ps1)$", n):
        return True
    return False


def score_process(
    *,
    name: str = "",
    path: str = "",
    signature: Optional[str] = None,
    cpu_percent: float = 0.0,
    ram_percent: float = 0.0,
) -> RiskAssessment:
    """
    Compute additive risk score for a running / new process.
    """
    score = 0
    factors: list[str] = []

    if is_unsigned(signature) and path:
        score += config.RISK_WEIGHT_UNSIGNED
        factors.append(f"Unsigned executable +{config.RISK_WEIGHT_UNSIGNED}")

    if is_temp_path(path):
        score += config.RISK_WEIGHT_TEMP_FOLDER
        factors.append(f"Temp / Downloads folder +{config.RISK_WEIGHT_TEMP_FOLDER}")

    if path and not is_trusted_path(path) and not is_temp_path(path):
        # Unknown location only if we have a path outside trusted roots
        # and it's not already counted as temp
        score += config.RISK_WEIGHT_UNKNOWN_LOCATION
        factors.append(f"Unknown location +{config.RISK_WEIGHT_UNKNOWN_LOCATION}")

    if cpu_percent >= config.CPU_ANOMALY_THRESHOLD:
        score += config.RISK_WEIGHT_HIGH_CPU
        factors.append(f"High CPU ({cpu_percent:.0f}%) +{config.RISK_WEIGHT_HIGH_CPU}")

    if ram_percent >= config.RAM_ANOMALY_THRESHOLD:
        score += config.RISK_WEIGHT_HIGH_RAM
        factors.append(f"High RAM ({ram_percent:.0f}%) +{config.RISK_WEIGHT_HIGH_RAM}")

    name_l = (name or "").lower()
    if any(s in name_l for s in config.SUSPICIOUS_PROCESS_NAMES):
        score += config.RISK_WEIGHT_SUSPICIOUS_NAME
        factors.append(f"Suspicious process name +{config.RISK_WEIGHT_SUSPICIOUS_NAME}")

    if looks_like_masquerade(name):
        score += config.RISK_WEIGHT_MASQUERADE
        factors.append(f"Masquerading name +{config.RISK_WEIGHT_MASQUERADE}")

    score = max(0, min(100, score))
    return RiskAssessment(score=score, level=score_to_level(score), factors=factors)


def score_file(
    *,
    path: str,
    signature: Optional[str] = None,
    suspicious_extension: bool = False,
) -> RiskAssessment:
    """Lightweight file placement / signature scoring for scanner output."""
    score = 0
    factors: list[str] = []
    name = Path(path).name if path else ""

    if is_unsigned(signature):
        score += config.RISK_WEIGHT_UNSIGNED
        factors.append(f"Unsigned / no signature +{config.RISK_WEIGHT_UNSIGNED}")
    if is_temp_path(path):
        score += config.RISK_WEIGHT_TEMP_FOLDER
        factors.append(f"Suspicious location +{config.RISK_WEIGHT_TEMP_FOLDER}")
    elif path and not is_trusted_path(path):
        score += config.RISK_WEIGHT_UNKNOWN_LOCATION
        factors.append(f"Unknown location +{config.RISK_WEIGHT_UNKNOWN_LOCATION}")
    if suspicious_extension:
        score += 25
        factors.append("Suspicious extension +25")
    if looks_like_masquerade(name):
        score += config.RISK_WEIGHT_MASQUERADE
        factors.append(f"Masquerading filename +{config.RISK_WEIGHT_MASQUERADE}")

    score = max(0, min(100, score))
    return RiskAssessment(score=score, level=score_to_level(score), factors=factors)
