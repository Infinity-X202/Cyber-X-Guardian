"""
Shared finding model for Emergency Security Scan / Recovery Mode.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional
import uuid


@dataclass
class Finding:
    """Single security finding shown to the user."""

    finding_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    category: str = "general"  # malware | process | startup | browser | health | cleanup
    name: str = ""
    path: str = ""
    reason: str = ""
    risk: str = "LOW"  # LOW | MEDIUM | HIGH
    risk_score: int = 0
    recommended_action: str = "Review"
    process_pid: Optional[int] = None
    file_hash: Optional[str] = None
    signature: Optional[str] = None
    details: dict[str, Any] = field(default_factory=dict)
    quarantined: bool = False
    quarantine_id: Optional[str] = None
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def format_text(self) -> str:
        return (
            f"File:\n{self.name or '(n/a)'}\n\n"
            f"Percorso:\n{self.path or '(n/a)'}\n\n"
            f"Motivo:\n{self.reason}\n\n"
            f"Rischio:\n{self.risk}\n\n"
            f"Azione consigliata:\n{self.recommended_action}"
        )


def is_protected_path(path: str) -> bool:
    """Return True if path is under a protected system prefix (never auto-delete)."""
    import config

    if not path:
        return True
    lowered = path.lower().replace("/", "\\") if config.IS_WINDOWS else path.lower()
    for prefix in config.PROTECTED_SYSTEM_PREFIXES:
        p = prefix.replace("/", "\\") if config.IS_WINDOWS else prefix
        if lowered.startswith(p):
            return True
    return False
