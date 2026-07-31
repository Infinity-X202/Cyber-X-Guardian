"""
Process investigation for Emergency Scan.
"""

from __future__ import annotations

import logging
from typing import Optional

import psutil

import config
from core.risk_score import score_process
from recovery.models import Finding
from utils.signature import get_file_signature

logger = logging.getLogger(__name__)


class ProcessAuditor:
    """Investigate running processes for suspicious behavior / placement."""

    def audit(self, *, check_signatures: bool = False, min_score: int = 31) -> list[Finding]:
        findings: list[Finding] = []
        for proc in psutil.process_iter(
            ["pid", "name", "exe", "cpu_percent", "memory_percent", "ppid"]
        ):
            try:
                info = proc.info
                name = info.get("name") or ""
                exe = info.get("exe") or ""
                cpu = float(info.get("cpu_percent") or 0.0)
                mem = float(info.get("memory_percent") or 0.0)
                sig = get_file_signature(exe) if (check_signatures and exe) else None
                # When signatures are not checked, pass a sentinel so unsigned weight is skipped
                assessment = score_process(
                    name=name,
                    path=exe,
                    signature="Skipped" if not check_signatures else sig,
                    cpu_percent=cpu,
                    ram_percent=mem,
                )
                # Still score placement / name / resources
                if not check_signatures and not exe:
                    # Hidden / inaccessible path is itself suspicious
                    from core.risk_score import RiskAssessment, score_to_level

                    score = max(assessment.score, 45)
                    factors = list(assessment.factors) + ["Path unavailable (access denied / hidden)"]
                    assessment = RiskAssessment(score=score, level=score_to_level(score), factors=factors)
                if assessment.score < min_score:
                    continue

                risk = assessment.level.value.upper()
                if risk == "INFO":
                    risk = "LOW"
                if risk == "CRITICAL":
                    risk = "HIGH"

                action = "Terminate + Quarantine" if assessment.score >= 71 else "Investigate"
                findings.append(
                    Finding(
                        category="process",
                        name=name,
                        path=exe or "(path unavailable — possible hidden/access denied)",
                        reason="; ".join(assessment.factors) or "Elevated process risk",
                        risk=risk,
                        risk_score=assessment.score,
                        recommended_action=action,
                        process_pid=info.get("pid"),
                        signature=sig,
                        details={
                            "cpu": cpu,
                            "ram": mem,
                            "ppid": info.get("ppid"),
                            "hidden_path": not bool(exe),
                        },
                    )
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        findings.sort(key=lambda f: f.risk_score, reverse=True)
        return findings
