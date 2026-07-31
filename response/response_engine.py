"""
Automatic Security Response (ASR) engine.

Terminates processes, blocks connections (best-effort), isolates files,
backs up configuration and restores compromised settings — with user
confirmation for critical actions.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

import psutil

import config
from quarantine.quarantine_manager import quarantine_manager
from utils.risk import RiskLevel, SecurityEvent, ThreatType

logger = logging.getLogger(__name__)

ConfirmCallback = Callable[[str, SecurityEvent], bool]


class ResponseEngine:
    def __init__(self) -> None:
        self._confirm: Optional[ConfirmCallback] = None
        self._backup_dir = config.DATA_DIR / "config_backups"
        self._backup_dir.mkdir(parents=True, exist_ok=True)

    def set_confirm_callback(self, callback: ConfirmCallback) -> None:
        self._confirm = callback

    def _needs_confirm(self, action: str, event: SecurityEvent) -> bool:
        if not config.REQUIRE_CONFIRMATION_CRITICAL:
            return True
        # Auto-allow non-destructive / configured auto actions
        if action == "quarantine" and config.AUTO_QUARANTINE_HIGH_RISK:
            if event.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
                return True
        if action == "kill" and event.threat_type == ThreatType.RANSOMWARE and config.AUTO_KILL_RANSOMWARE:
            return True
        if self._confirm:
            return self._confirm(action, event)
        # Headless / no GUI: deny critical kill/block without confirmation
        if action in ("kill", "block_network", "restore_settings"):
            logger.warning("Critical action %s skipped (no confirmation callback)", action)
            return False
        return True

    def handle_event(self, event: SecurityEvent) -> list[str]:
        """Apply policy-based automatic responses. Returns list of actions taken."""
        actions: list[str] = []

        if event.threat_type == ThreatType.RANSOMWARE:
            if event.process_pid and self._needs_confirm("kill", event):
                if self.kill_process(event.process_pid):
                    actions.append(f"terminated_pid:{event.process_pid}")
            if event.file_path and self._needs_confirm("quarantine", event):
                rec = quarantine_manager.quarantine_file(
                    event.file_path,
                    reason=event.reason,
                    threat_type=event.threat_type.value,
                    risk_level=event.risk_level.value,
                    event=event,
                )
                if rec:
                    actions.append(f"quarantined:{rec['quarantine_id']}")

        elif event.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
            if event.file_path and Path(event.file_path).is_file() and self._needs_confirm("quarantine", event):
                rec = quarantine_manager.quarantine_file(
                    event.file_path,
                    reason=event.reason,
                    threat_type=event.threat_type.value,
                    risk_level=event.risk_level.value,
                    event=event,
                )
                if rec:
                    actions.append(f"quarantined:{rec['quarantine_id']}")

            if event.remote_ip and self._needs_confirm("block_network", event):
                if self.block_ip(event.remote_ip):
                    actions.append(f"blocked_ip:{event.remote_ip}")

        if actions:
            event.action_taken = ", ".join(actions)
        return actions

    def kill_process(self, pid: int) -> bool:
        try:
            proc = psutil.Process(pid)
            name = proc.name()
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except psutil.TimeoutExpired:
                proc.kill()
            logger.info("Terminated process %s (pid=%s)", name, pid)
            return True
        except (psutil.Error, OSError) as exc:
            logger.error("Failed to kill pid %s: %s", pid, exc)
            return False

    def block_ip(self, ip: str) -> bool:
        """Best-effort firewall block (Windows netsh / Linux iptables|nft)."""
        try:
            if config.IS_WINDOWS:
                rule = f"CXG_Block_{ip.replace('.', '_')}"
                cmd = [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={rule}", "dir=out", "action=block",
                    f"remoteip={ip}", "enable=yes",
                ]
                result = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=15,
                    creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
                )
                return result.returncode == 0
            else:
                # Prefer iptables
                cmd = ["iptables", "-A", "OUTPUT", "-d", ip, "-j", "DROP"]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
                return result.returncode == 0
        except Exception as exc:
            logger.error("block_ip failed for %s: %s", ip, exc)
            return False

    def isolate_file(self, path: str) -> bool:
        rec = quarantine_manager.quarantine_file(path, reason="Manual isolation")
        return rec is not None

    def backup_configuration(self) -> Path:
        """Snapshot useful security-related config artifacts."""
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out = self._backup_dir / f"backup_{stamp}"
        out.mkdir(parents=True, exist_ok=True)
        manifest = {"created_at": stamp, "items": []}

        # Copy IOC + YARA rules as recoverable baseline
        for src in (config.IOC_DB_PATH, config.YARA_RULES_DIR):
            try:
                if src.is_file():
                    dest = out / src.name
                    shutil.copy2(src, dest)
                    manifest["items"].append(str(dest))
                elif src.is_dir():
                    dest = out / src.name
                    shutil.copytree(src, dest, dirs_exist_ok=True)
                    manifest["items"].append(str(dest))
            except OSError:
                continue

        if config.IS_WINDOWS:
            # Export Run keys via reg.exe (best-effort)
            try:
                reg_out = out / "run_hkcu.reg"
                subprocess.run(
                    ["reg", "export", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", str(reg_out), "/y"],
                    capture_output=True, timeout=20,
                    creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
                )
                manifest["items"].append(str(reg_out))
            except Exception:
                pass

        (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        logger.info("Configuration backup created at %s", out)
        return out

    def restore_settings(self, backup_path: str | Path) -> bool:
        path = Path(backup_path)
        if not path.exists():
            return False
        # Restore IOC / rules from backup
        try:
            ioc = path / "ioc_database.json"
            if ioc.exists():
                shutil.copy2(ioc, config.IOC_DB_PATH)
            yara = path / "yara"
            if yara.is_dir():
                shutil.copytree(yara, config.YARA_RULES_DIR, dirs_exist_ok=True)
            return True
        except OSError:
            logger.exception("restore_settings failed")
            return False


response_engine = ResponseEngine()
