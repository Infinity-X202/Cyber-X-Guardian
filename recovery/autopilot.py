"""
Auto Pilot — fully automated emergency remediation (V0.3+).

Runs scan → quarantine HIGH malware → disable HIGH startup → kill HIGH
temp processes → safe temp cleanup → reports.

Safety rails (never removed):
  * protected system paths are never quarantined/deleted
  * services are never auto-disabled
  * quarantine + backup instead of permanent delete
  * known-benign startup names are skipped
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

import config
from ai_assistant.analyzer import remediation_analyzer
from core.risk_score import is_temp_path, is_trusted_path
from recovery.emergency_scanner import EmergencyScanResult, emergency_scanner
from recovery.models import Finding, is_protected_path
from recovery.startup_disable import startup_manager
from recovery.system_cleanup import system_cleanup

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[str, int, int], None]

# Do not auto-disable these even if scored medium/high by heuristics
STARTUP_ALLOWLIST = {
    "onedrive", "securityhealth", "rtkauduservice", "igfxtray",
    "disney", "steam", "discord", "spotify", "dropbox", "googledrive",
    "proton drive", "signal", "tailscale", "nvidia", "amd", "realtek",
}


@dataclass
class AutopilotResult:
    scan: Optional[EmergencyScanResult] = None
    quarantined: int = 0
    startups_disabled: int = 0
    processes_killed: int = 0
    cleanup_deleted: int = 0
    cleanup_freed_bytes: int = 0
    skipped: list[str] = field(default_factory=list)
    actions_log: list[str] = field(default_factory=list)
    ai_summary: str = ""
    duration_seconds: float = 0.0

    def print_summary(self) -> None:
        print()
        print("=" * 60)
        print("Cyber X Guardian — AUTO PILOT COMPLETE")
        print("=" * 60)
        if self.scan:
            print(f"Findings: {len(self.scan.findings)}  HIGH: {self.scan.high}  MEDIUM: {self.scan.medium}")
            if self.scan.json_report:
                print(f"JSON: {self.scan.json_report}")
            if self.scan.pdf_report:
                print(f"PDF:  {self.scan.pdf_report}")
        print(f"Quarantined:       {self.quarantined}")
        print(f"Startup disabled:  {self.startups_disabled}")
        print(f"Processes killed:  {self.processes_killed}")
        print(f"Cleanup files:     {self.cleanup_deleted} ({self.cleanup_freed_bytes // 1024} KB)")
        print(f"Duration:          {self.duration_seconds:.1f}s")
        if self.actions_log:
            print("\nActions:")
            for line in self.actions_log[:40]:
                print(f"  - {line}")
        if self.skipped:
            print(f"\nSkipped ({len(self.skipped)}):")
            for line in self.skipped[:15]:
                print(f"  - {line}")
        if self.ai_summary:
            print("\nAI:")
            print(self.ai_summary)
        print("=" * 60)


class AutoPilot:
    """Hands-free remediation orchestrator."""

    def run(
        self,
        *,
        on_progress: Optional[ProgressCallback] = None,
        cleanup: bool = True,
        kill_temp_processes: bool = True,
        disable_startup: bool = True,
        quarantine: bool = True,
    ) -> AutopilotResult:
        started = datetime.now(timezone.utc)
        out = AutopilotResult()

        def prog(msg: str, cur: int = 0, total: int = 1) -> None:
            if on_progress:
                on_progress(msg, cur, total)
            logger.info("Autopilot: %s", msg)

        # 1) Full emergency scan (no per-item prompts)
        prog("Scanning system…", 1, 5)
        scan = emergency_scanner.run(
            quarantine_high=False,  # we quarantine in autopilot with stricter filters
            confirm_quarantine=False,
            check_signatures=False,
            include_browser=True,
            on_progress=on_progress,
        )
        out.scan = scan

        # 2) Quarantine HIGH malware (temp / unknown only)
        if quarantine:
            prog("Auto-quarantine HIGH malware…", 2, 5)
            backup_root = config.RECOVERY_BACKUP_DIR / f"autopilot_{started.strftime('%Y%m%dT%H%M%SZ')}"
            backup_root.mkdir(parents=True, exist_ok=True)
            for f in scan.findings:
                if not self._should_quarantine(f):
                    if f.category == "malware" and f.risk == "HIGH":
                        out.skipped.append(f"quarantine skipped: {f.name}")
                    continue
                if emergency_scanner._safe_quarantine(f, backup_root):
                    out.quarantined += 1
                    out.actions_log.append(f"QUARANTINE {f.path}")

        # 3) Disable HIGH suspicious startup
        if disable_startup:
            prog("Auto-disable HIGH startup…", 3, 5)
            for f in scan.findings:
                if f.category != "startup":
                    continue
                if not self._should_disable_startup(f):
                    if f.risk == "HIGH":
                        out.skipped.append(f"startup skipped: {f.name}")
                    continue
                result = startup_manager.disable(f, confirm=True)
                if result.success:
                    out.startups_disabled += 1
                    out.actions_log.append(f"DISABLE_STARTUP {f.name} ({result.backup_path})")
                else:
                    out.skipped.append(f"startup fail {f.name}: {result.message}")

        # 4) Kill HIGH processes running from temp
        if kill_temp_processes:
            prog("Terminate HIGH temp processes…", 4, 5)
            try:
                from response.response_engine import response_engine
            except Exception:
                response_engine = None
            for f in scan.findings:
                if f.category != "process" or f.risk != "HIGH":
                    continue
                if not f.process_pid:
                    continue
                if not self._should_kill_process(f):
                    out.skipped.append(f"kill skipped: {f.name} pid={f.process_pid}")
                    continue
                if response_engine and response_engine.kill_process(f.process_pid):
                    out.processes_killed += 1
                    out.actions_log.append(f"KILL {f.name} pid={f.process_pid}")
                else:
                    out.skipped.append(f"kill failed: {f.name} pid={f.process_pid}")

        # 5) Safe cleanup
        if cleanup:
            prog("Safe temp cleanup…", 5, 5)
            preview = system_cleanup.preview(max_age_hours=48, limit=300)
            result = system_cleanup.apply(
                [i.path for i in preview.items],
                confirm=True,
            )
            out.cleanup_deleted = result.deleted_files
            out.cleanup_freed_bytes = result.freed_bytes
            out.actions_log.append(
                f"CLEANUP {result.deleted_files} files / {result.freed_bytes // 1024} KB"
            )

        # AI summary
        plan = remediation_analyzer.plan_from_findings(scan.findings, limit=5)
        out.ai_summary = (
            f"Auto Pilot ha completato la remediation automatica. "
            f"Quarantena={out.quarantined}, Startup disabilitati={out.startups_disabled}, "
            f"Processi terminati={out.processes_killed}, Cleanup={out.cleanup_deleted}. "
            f"{plan.explanation}"
        )

        # Refresh reports with action counts
        if scan:
            actions = {
                "quarantined": out.quarantined,
                "startups_disabled": out.startups_disabled,
                "processes_killed": out.processes_killed,
                "cleanup_deleted": out.cleanup_deleted,
                "autopilot": True,
            }
            scan.json_report = emergency_scanner.reporter.write_json(scan.findings, actions)
            scan.pdf_report = emergency_scanner.reporter.write_pdf(scan.findings, actions)

        out.duration_seconds = (datetime.now(timezone.utc) - started).total_seconds()
        prog("Auto Pilot done", 5, 5)
        return out

    def _should_quarantine(self, f: Finding) -> bool:
        """Auto-quarantine Temp threats; never bulk-quarantine Downloads installers."""
        if f.category != "malware":
            return False
        if not f.path or is_protected_path(f.path):
            return False
        if "no auto quarantine" in (f.recommended_action or "").lower():
            return False
        if is_trusted_path(f.path):
            return False
        path_l = f.path.lower().replace("/", "\\")
        # Never auto-quarantine Desktop / Downloads bulk installers (user files)
        if "\\downloads\\" in path_l or "\\desktop\\" in path_l:
            return f.risk == "HIGH" and f.risk_score >= 90
        # Temp: auto for MEDIUM+ 
        if is_temp_path(f.path) and f.risk_score >= 45:
            return True
        return f.risk == "HIGH" and f.risk_score >= 75

    def _should_disable_startup(self, f: Finding) -> bool:
        source = (f.details or {}).get("source", "")
        if source == "service":
            return False
        name_l = (f.name or "").lower()
        if any(a in name_l for a in STARTUP_ALLOWLIST):
            return False
        path = f.path or ""
        if path and is_trusted_path(path):
            return False
        if path and is_protected_path(path) and "startup" not in path.lower():
            return False
        # Auto-disable only clearly risky persistence (HIGH / temp / fake updater)
        if is_temp_path(path):
            return f.risk_score >= 50
        if f.risk == "HIGH" or f.risk_score >= 80:
            return True
        path_l = path.lower().replace("/", "\\")
        if "update" in name_l and f.risk_score >= 50:
            if "\\appdata\\" in path_l or is_temp_path(path) or not path:
                return True
        return False

    def _should_kill_process(self, f: Finding) -> bool:
        path = f.path or ""
        if not path or path.startswith("("):
            return False
        if is_protected_path(path) or is_trusted_path(path):
            return False
        name_l = (f.name or "").lower()
        if any(a in name_l for a in STARTUP_ALLOWLIST):
            return False
        return is_temp_path(path) or f.risk_score >= 85


autopilot = AutoPilot()
