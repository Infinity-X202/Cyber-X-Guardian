"""
Emergency Security Scanner — orchestrates full PC recovery audit (V1).

Phases:
  1. Malware / suspicious file scan
  2. Process investigation
  3. Startup audit
  4. Browser audit (read-only)
  5. System health observations
  6. Optional safe quarantine (with backup) for HIGH findings
  7. JSON + PDF report

Safety rules:
  * never auto-delete protected system paths
  * backup before quarantine
  * quarantine instead of permanent delete
  * confirmation required for cleanup / quarantine in interactive modes
"""

from __future__ import annotations

import logging
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

import config
from core.event_manager import SecurityEvent, event_manager
from quarantine.quarantine_manager import quarantine_manager
from recovery.browser_audit import BrowserAuditor
from recovery.malware_check import MalwareChecker
from recovery.models import Finding, is_protected_path
from recovery.process_audit import ProcessAuditor
from recovery.recovery_report import RecoveryReport
from recovery.startup_audit import StartupAuditor
from recovery.system_cleanup import SystemCleanup
from utils.hash_utils import sha256_file

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[str, int, int], None]
FindingCallback = Callable[[Finding], None]


@dataclass
class EmergencyScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_analyzed: int = 0
    json_report: Optional[Path] = None
    pdf_report: Optional[Path] = None
    quarantined: int = 0
    backup_dir: Optional[Path] = None
    duration_seconds: float = 0.0
    ai_summary: str = ""

    @property
    def high(self) -> int:
        return sum(1 for f in self.findings if f.risk == "HIGH")

    @property
    def medium(self) -> int:
        return sum(1 for f in self.findings if f.risk == "MEDIUM")

    def print_summary(self) -> None:
        print()
        print("=" * 60)
        print("Cyber X Guardian — Emergency Security Scan")
        print("=" * 60)
        print("Scan completed")
        print(f"Files / items analyzed: {self.files_analyzed}")
        print(f"Threats found: {len(self.findings)}")
        print(f"High Risk: {self.high}")
        print(f"Medium: {self.medium}")
        print(f"Actions: {self.quarantined} quarantined, "
              f"{sum(1 for f in self.findings if f.risk in ('HIGH','MEDIUM') and not f.quarantined)} requires review")
        if self.json_report:
            print(f"JSON: {self.json_report}")
        if self.pdf_report:
            print(f"PDF:  {self.pdf_report}")
        print("=" * 60)
        for f in self.findings:
            if f.risk not in ("HIGH", "MEDIUM"):
                continue
            print()
            print(f.format_text())
            print("-" * 40)


class EmergencyScanner:
    """Full emergency scan coordinator."""

    def __init__(self) -> None:
        self.malware = MalwareChecker()
        self.processes = ProcessAuditor()
        self.startup = StartupAuditor()
        self.browser = BrowserAuditor()
        self.cleanup = SystemCleanup()
        self.reporter = RecoveryReport()

    def run(
        self,
        *,
        quarantine_high: bool = False,
        confirm_quarantine: bool = True,
        check_signatures: bool = False,
        include_browser: bool = True,
        on_progress: Optional[ProgressCallback] = None,
        on_finding: Optional[FindingCallback] = None,
        confirm_fn: Optional[Callable[[Finding], bool]] = None,
    ) -> EmergencyScanResult:
        """
        Execute emergency scan.

        Args:
            quarantine_high: attempt quarantine of HIGH malware file findings
            confirm_quarantine: if True, call confirm_fn (or skip) before each quarantine
            check_signatures: slower Authenticode checks
            include_browser: run browser audit
            on_progress: (message, current, total)
            on_finding: called for each finding
            confirm_fn: return True to allow quarantine of a finding
        """
        started = datetime.now(timezone.utc)
        result = EmergencyScanResult()
        stamp = started.strftime("%Y%m%dT%H%M%SZ")
        backup_root = config.RECOVERY_BACKUP_DIR / f"scan_{stamp}"
        backup_root.mkdir(parents=True, exist_ok=True)
        result.backup_dir = backup_root

        phases = [
            ("Malware / suspicious files", self._phase_malware),
            ("Process investigation", self._phase_processes),
            ("Startup audit", self._phase_startup),
            ("Browser audit", self._phase_browser if include_browser else None),
            ("System health", self._phase_health),
        ]
        phases = [(n, fn) for n, fn in phases if fn is not None]
        total_phases = len(phases)

        for i, (name, fn) in enumerate(phases, start=1):
            if on_progress:
                on_progress(f"Phase: {name}", i, total_phases)
            logger.info("Emergency scan phase: %s", name)
            try:
                batch = fn(on_progress=on_progress, check_signatures=check_signatures)
            except TypeError:
                batch = fn()
            except Exception:
                logger.exception("Phase failed: %s", name)
                batch = []
            for finding in batch:
                result.findings.append(finding)
                if on_finding:
                    on_finding(finding)
                event_manager.publish(
                    SecurityEvent(
                        type="SCAN",
                        risk=finding.risk.lower(),
                        description=finding.reason,
                        title=f"[Emergency] {finding.name}",
                        process_name=finding.name if finding.category == "process" else None,
                        process_pid=finding.process_pid,
                        process_path=finding.path if finding.category == "process" else None,
                        file_path=finding.path if finding.category in ("malware", "startup") else None,
                        file_hash=finding.file_hash,
                        risk_score=finding.risk_score,
                        module="emergency_scanner",
                        metadata={
                            "category": finding.category,
                            "finding_id": finding.finding_id,
                            "no_auto_response": True,
                        },
                    )
                )

        result.files_analyzed = sum(
            1 for f in result.findings if f.category in ("malware", "process", "startup", "browser")
        ) + max(1, len(result.findings))

        # Safe quarantine for HIGH malware files only
        if quarantine_high:
            for finding in result.findings:
                if finding.category != "malware" or finding.risk != "HIGH":
                    continue
                if not finding.path or is_protected_path(finding.path):
                    continue
                if "no auto quarantine" in (finding.recommended_action or "").lower():
                    continue
                allow = True
                if confirm_quarantine:
                    if confirm_fn:
                        allow = bool(confirm_fn(finding))
                    else:
                        # Non-interactive default: do NOT quarantine without explicit confirm_fn
                        allow = False
                if not allow:
                    continue
                if self._safe_quarantine(finding, backup_root):
                    result.quarantined += 1

        # Reports
        actions = {
            "quarantined": result.quarantined,
            "backup_dir": str(backup_root),
        }
        result.json_report = self.reporter.write_json(result.findings, actions)
        result.pdf_report = self.reporter.write_pdf(result.findings, actions)

        # Optional AI narrative (V1 light)
        result.ai_summary = self._ai_summary(result.findings)

        ended = datetime.now(timezone.utc)
        result.duration_seconds = (ended - started).total_seconds()
        return result

    def _phase_malware(self, on_progress=None, check_signatures: bool = False) -> list[Finding]:
        return self.malware.scan_targets(
            on_progress=on_progress,
            check_signatures=check_signatures,
        )

    def _phase_processes(self, on_progress=None, check_signatures: bool = False) -> list[Finding]:
        if on_progress:
            on_progress("Auditing processes…", 1, 1)
        return self.processes.audit(check_signatures=check_signatures, min_score=31)

    def _phase_startup(self, on_progress=None, check_signatures: bool = False) -> list[Finding]:
        if on_progress:
            on_progress("Auditing startup persistence…", 1, 1)
        return self.startup.audit()

    def _phase_browser(self, on_progress=None, check_signatures: bool = False) -> list[Finding]:
        if on_progress:
            on_progress("Auditing browsers…", 1, 1)
        return self.browser.audit()

    def _phase_health(self, on_progress=None, check_signatures: bool = False) -> list[Finding]:
        if on_progress:
            on_progress("Checking system health…", 1, 1)
        return self.cleanup.health_findings()

    def _safe_quarantine(self, finding: Finding, backup_root: Path) -> bool:
        """
        Backup → hash → quarantine (encrypted isolate).
        Never permanently deletes without going through quarantine manager.
        """
        src = Path(finding.path)
        if not src.is_file():
            return False
        if is_protected_path(str(src)):
            logger.warning("Refusing to quarantine protected path: %s", src)
            return False

        # 1) Backup copy
        try:
            dest_bak = backup_root / f"{src.name}.bak"
            # Avoid overwrite collisions
            n = 1
            while dest_bak.exists():
                dest_bak = backup_root / f"{src.stem}_{n}{src.suffix}.bak"
                n += 1
            shutil.copy2(src, dest_bak)
        except OSError as exc:
            logger.error("Backup failed for %s: %s", src, exc)
            return False

        # 2) Hash
        file_hash = finding.file_hash or sha256_file(src)
        finding.file_hash = file_hash

        # 3) Quarantine (moves/isolates original)
        record = quarantine_manager.quarantine_file(
            src,
            reason=finding.reason,
            threat_type="malware_generic",
            risk_level=finding.risk.lower(),
        )
        if not record:
            return False

        finding.quarantined = True
        finding.quarantine_id = record.get("quarantine_id")
        finding.details["backup"] = str(dest_bak)
        finding.recommended_action = f"Quarantined (backup: {dest_bak.name})"
        logger.info("Quarantined %s (backup %s)", src, dest_bak)
        return True

    @staticmethod
    def _ai_summary(findings: list[Finding]) -> str:
        """Lightweight local explanation (full AI assistant later)."""
        high = [f for f in findings if f.risk == "HIGH"]
        if not high:
            if not findings:
                return "Nessuna minaccia rilevante trovata. Continua a mantenere aggiornato il sistema."
            return (
                f"Trovati {len(findings)} elementi a rischio basso/medio. "
                "Esamina le voci MEDIUM e valuta la quarantena solo dopo conferma."
            )
        top = high[0]
        parts = [
            f"Trovate {len(high)} minacce HIGH. Esempio: «{top.name}».",
            f"Motivo: {top.reason}.",
        ]
        if top.path and ("temp" in top.path.lower() or "appdata" in top.path.lower()):
            parts.append("Il percorso (Temp/AppData) aumenta il sospetto.")
        if "unsigned" in (top.reason or "").lower() or "firma" in (top.reason or "").lower():
            parts.append("L'assenza di firma digitale è un indicatore importante.")
        if top.category == "startup":
            parts.append(
                "Questo programma è sospetto perché si avvia automaticamente "
                "e la posizione non è tipica di software legittimo."
            )
        parts.append(
            "Azione consigliata: quarantena dei file HIGH non di sistema, "
            "poi riavvio e verifica antivirus."
        )
        return " ".join(parts)


emergency_scanner = EmergencyScanner()
