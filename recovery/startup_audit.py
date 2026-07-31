"""
Startup Security Audit — Startup folder, Registry Run keys, Scheduled Tasks, Services.
"""

from __future__ import annotations

import logging
import os
import subprocess
from pathlib import Path
from typing import Optional

import config
from core.risk_score import is_temp_path, is_trusted_path, score_to_level
from recovery.models import Finding

logger = logging.getLogger(__name__)


class StartupAuditor:
    """Audit persistence mechanisms commonly abused by malware."""

    def audit(self) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._audit_startup_folder())
        if config.IS_WINDOWS:
            findings.extend(self._audit_registry_run())
            findings.extend(self._audit_scheduled_tasks())
            findings.extend(self._audit_services())
        else:
            findings.extend(self._audit_linux_autostart())
        return findings

    def _make_finding(
        self,
        name: str,
        location: str,
        path: str,
        reasons: list[str],
        score: int,
        source: str,
    ) -> Finding:
        level = score_to_level(score)
        risk = level.value.upper()
        if risk in ("INFO", "CRITICAL"):
            risk = "LOW" if risk == "INFO" else "HIGH"
        action = "Quarantine / Disable" if score >= 71 else ("Review" if score >= 31 else "Monitor")
        return Finding(
            category="startup",
            name=name,
            path=path or location,
            reason="; ".join(reasons) or f"Startup entry via {source}",
            risk=risk,
            risk_score=score,
            recommended_action=action,
            details={"location": location, "source": source},
        )

    def _score_path(self, path: str, name: str = "") -> tuple[int, list[str]]:
        score = 0
        reasons: list[str] = []
        if not path:
            score += 40
            reasons.append("Missing binary path")
            return score, reasons
        if is_temp_path(path) or "appdata" in path.lower() and "temp" in path.lower():
            score += 50
            reasons.append("Points to Temp / suspicious AppData location")
        elif not is_trusted_path(path):
            score += 35
            reasons.append("Unknown / non-system location")
            if "appdata" in path.lower():
                reasons.append("Location: AppData")
                score += 15
        name_l = (name or Path(path).name).lower()
        if any(s in name_l for s in config.SUSPICIOUS_PROCESS_NAMES):
            score += 40
            reasons.append("Suspicious name")
        if "update" in name_l and not is_trusted_path(path):
            score += 20
            reasons.append("Updater-like name outside trusted path")
        return min(100, score), reasons

    def _audit_startup_folder(self) -> list[Finding]:
        findings: list[Finding] = []
        dirs: list[Path] = []
        if config.IS_WINDOWS:
            dirs = [
                Path(os.environ.get("APPDATA", ""))
                / "Microsoft"
                / "Windows"
                / "Start Menu"
                / "Programs"
                / "Startup",
                Path(os.environ.get("PROGRAMDATA", ""))
                / "Microsoft"
                / "Windows"
                / "Start Menu"
                / "Programs"
                / "StartUp",
            ]
        else:
            dirs = [Path.home() / ".config" / "autostart", Path("/etc/xdg/autostart")]

        for d in dirs:
            if not d.exists():
                continue
            try:
                for item in d.iterdir():
                    if item.name.startswith("."):
                        continue
                    target = str(item)
                    score, reasons = self._score_path(target, item.name)
                    if score < 20:
                        continue
                    findings.append(
                        self._make_finding(
                            name=item.name,
                            location=str(d),
                            path=target,
                            reasons=reasons or ["Startup folder entry"],
                            score=max(score, 40),
                            source="startup_folder",
                        )
                    )
            except OSError:
                continue
        return findings

    def _audit_registry_run(self) -> list[Finding]:
        findings: list[Finding] = []
        try:
            import winreg
        except ImportError:
            return findings

        keys = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
        ]
        for hive, subkey, label in keys:
            try:
                with winreg.OpenKey(hive, subkey) as key:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                            i += 1
                            path = self._extract_path(str(value))
                            score, reasons = self._score_path(path, name)
                            if score < 25:
                                continue
                            findings.append(
                                self._make_finding(
                                    name=name,
                                    location=label,
                                    path=path or str(value),
                                    reasons=reasons,
                                    score=score,
                                    source="registry",
                                )
                            )
                        except OSError:
                            break
            except OSError:
                continue
        return findings

    def _audit_scheduled_tasks(self) -> list[Finding]:
        findings: list[Finding] = []
        try:
            # Lightweight list (avoid /v which can take minutes on some PCs)
            result = subprocess.run(
                ["schtasks", "/query", "/fo", "CSV"],
                capture_output=True,
                text=True,
                timeout=20,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
            )
            if result.returncode != 0:
                return findings
            import csv
            from io import StringIO

            reader = csv.DictReader(StringIO(result.stdout))
            count = 0
            for row in reader:
                if count >= 40:
                    break
                task_name = (row.get("TaskName") or row.get("Nome attività") or "").strip()
                if not task_name or "\\Microsoft\\" in task_name:
                    continue
                # Without /v we only have names — flag non-Microsoft user tasks for review
                score = 35
                reasons = ["Non-Microsoft scheduled task (review recommended)"]
                name = Path(task_name).name.lower()
                if any(s in name for s in ("update", "check", "helper", "temp")):
                    score = 55
                    reasons.append("Suspicious task naming pattern")
                count += 1
                findings.append(
                    self._make_finding(
                        name=Path(task_name).name,
                        location=f"Scheduled Task: {task_name}",
                        path=task_name,
                        reasons=reasons,
                        score=score,
                        source="scheduled_task",
                    )
                )
        except Exception:
            logger.debug("Scheduled task audit failed", exc_info=True)
        return findings

    def _audit_services(self) -> list[Finding]:
        findings: list[Finding] = []
        try:
            import psutil
        except ImportError:
            return findings
        try:
            for svc in psutil.win_service_iter():
                try:
                    info = svc.as_dict()
                    name = info.get("name") or ""
                    binpath = info.get("binpath") or ""
                    path = self._extract_path(binpath)
                    score, reasons = self._score_path(path, name)
                    if score < 45:
                        continue
                    findings.append(
                        self._make_finding(
                            name=name,
                            location=f"Service ({info.get('status')})",
                            path=path or binpath,
                            reasons=reasons,
                            score=score,
                            source="service",
                        )
                    )
                except (psutil.Error, OSError):
                    continue
        except Exception:
            logger.debug("Service audit failed", exc_info=True)
        return findings

    def _audit_linux_autostart(self) -> list[Finding]:
        findings: list[Finding] = []
        for d in (Path.home() / ".config" / "autostart", Path("/etc/xdg/autostart")):
            if not d.exists():
                continue
            for item in d.glob("*.desktop"):
                try:
                    text = item.read_text(encoding="utf-8", errors="ignore")
                    exec_line = ""
                    for line in text.splitlines():
                        if line.startswith("Exec="):
                            exec_line = line[5:].strip()
                            break
                    path = self._extract_path(exec_line)
                    score, reasons = self._score_path(path, item.stem)
                    if score < 25:
                        continue
                    findings.append(
                        self._make_finding(
                            name=item.stem,
                            location=str(d),
                            path=path or exec_line,
                            reasons=reasons,
                            score=score,
                            source="xdg_autostart",
                        )
                    )
                except OSError:
                    continue
        return findings

    @staticmethod
    def _extract_path(value: str) -> str:
        """Best-effort extract executable path from quoted command lines."""
        v = (value or "").strip()
        if not v:
            return ""
        if v.startswith('"'):
            end = v.find('"', 1)
            if end > 1:
                return v[1:end]
        # Unquoted path until space
        return v.split(" ")[0].strip()
