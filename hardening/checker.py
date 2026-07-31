"""
System hardening checks — password policy, updates, firewall, AV, ports, software.
"""

from __future__ import annotations

import logging
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass, asdict
from typing import Optional

import psutil

import config
from utils.risk import RiskLevel, SecurityEvent, ThreatType

logger = logging.getLogger(__name__)


@dataclass
class HardeningFinding:
    check: str
    status: str          # ok | warn | fail | unknown
    detail: str
    risk: str = "info"

    def to_event(self) -> Optional[SecurityEvent]:
        if self.status == "ok":
            return None
        risk = RiskLevel.MEDIUM if self.status == "warn" else RiskLevel.HIGH
        if self.status == "unknown":
            risk = RiskLevel.LOW
        return SecurityEvent(
            threat_type=ThreatType.HARDENING_ISSUE,
            risk_level=risk,
            title=f"Hardening: {self.check}",
            reason=self.detail,
            module="hardening",
            metadata=asdict(self),
        )


class HardeningChecker:
    def run_all(self) -> list[HardeningFinding]:
        findings = [
            self.check_firewall(),
            self.check_antivirus(),
            self.check_updates(),
            self.check_open_ports(),
            self.check_password_policy(),
            self.check_vulnerable_software(),
        ]
        return findings

    def check_firewall(self) -> HardeningFinding:
        if not config.CHECK_FIREWALL:
            return HardeningFinding("Firewall", "unknown", "Check disabled")
        try:
            if config.IS_WINDOWS:
                result = subprocess.run(
                    ["netsh", "advfirewall", "show", "allprofiles"],
                    capture_output=True, text=True, timeout=15,
                    creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
                )
                out = (result.stdout or "").lower()
                if "state                                 on" in out or "stato                                 on" in out:
                    # Some locales use "ON"
                    on_count = out.count(" on\n") + out.count(" on\r") + out.count("                                 on")
                    if on_count >= 1 or "on" in out:
                        # Heuristic: if any profile State ON
                        if "off" in out and out.count("off") >= out.count("on"):
                            return HardeningFinding(
                                "Firewall", "fail", "One or more firewall profiles appear OFF", "high"
                            )
                        return HardeningFinding("Firewall", "ok", "Windows Firewall profiles appear enabled")
                if "state" in out and "off" in out:
                    return HardeningFinding("Firewall", "fail", "Firewall profile(s) disabled", "high")
                return HardeningFinding("Firewall", "unknown", "Unable to parse firewall status")
            else:
                # ufw / firewalld / iptables presence
                if shutil.which("ufw"):
                    r = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=10)
                    if "active" in (r.stdout or "").lower():
                        return HardeningFinding("Firewall", "ok", "UFW is active")
                    return HardeningFinding("Firewall", "fail", "UFW installed but inactive", "high")
                if shutil.which("firewall-cmd"):
                    r = subprocess.run(["firewall-cmd", "--state"], capture_output=True, text=True, timeout=10)
                    if "running" in (r.stdout or "").lower():
                        return HardeningFinding("Firewall", "ok", "firewalld is running")
                    return HardeningFinding("Firewall", "warn", "firewalld not running", "medium")
                return HardeningFinding("Firewall", "warn", "No known firewall frontend detected", "medium")
        except Exception as exc:
            return HardeningFinding("Firewall", "unknown", f"Error: {exc}")

    def check_antivirus(self) -> HardeningFinding:
        if config.IS_WINDOWS:
            try:
                ps = shutil.which("powershell") or shutil.which("pwsh")
                if not ps:
                    return HardeningFinding("Antivirus", "unknown", "PowerShell not found")
                script = "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | Select-Object -ExpandProperty displayName"
                r = subprocess.run(
                    [ps, "-NoProfile", "-Command", script],
                    capture_output=True, text=True, timeout=20,
                    creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
                )
                names = [ln.strip() for ln in (r.stdout or "").splitlines() if ln.strip()]
                if names:
                    return HardeningFinding("Antivirus", "ok", f"Detected: {', '.join(names)}")
                return HardeningFinding(
                    "Antivirus", "warn",
                    "No AV product reported by SecurityCenter2 (Cyber X Guardian is active)",
                    "medium",
                )
            except Exception as exc:
                return HardeningFinding("Antivirus", "unknown", str(exc))
        # Linux: clamav presence
        if shutil.which("clamscan"):
            return HardeningFinding("Antivirus", "ok", "ClamAV (clamscan) found")
        return HardeningFinding(
            "Antivirus", "warn",
            "No traditional AV binary found; rely on Cyber X Guardian monitoring",
            "low",
        )

    def check_updates(self) -> HardeningFinding:
        if not config.CHECK_UPDATES:
            return HardeningFinding("Updates", "unknown", "Check disabled")
        try:
            if config.IS_WINDOWS:
                # Lightweight: report OS version; full update scan requires admin COM APIs
                ver = platform.platform()
                return HardeningFinding(
                    "Updates", "warn",
                    f"Verify Windows Update manually. Current: {ver}",
                    "medium",
                )
            else:
                if shutil.which("apt-get"):
                    return HardeningFinding(
                        "Updates", "warn",
                        "Run `apt update && apt upgrade` periodically",
                        "medium",
                    )
                return HardeningFinding("Updates", "unknown", f"OS: {platform.platform()}")
        except Exception as exc:
            return HardeningFinding("Updates", "unknown", str(exc))

    def check_open_ports(self) -> HardeningFinding:
        suspicious = []
        for conn in psutil.net_connections(kind="inet"):
            try:
                if conn.status == psutil.CONN_LISTEN and conn.laddr:
                    if conn.laddr.port in config.SUSPICIOUS_PORTS:
                        suspicious.append(conn.laddr.port)
            except (psutil.Error, OSError):
                continue
        if suspicious:
            return HardeningFinding(
                "Open ports", "fail",
                f"Suspicious listening ports: {sorted(set(suspicious))}",
                "high",
            )
        return HardeningFinding("Open ports", "ok", "No known high-risk listening ports detected")

    def check_password_policy(self) -> HardeningFinding:
        if config.IS_WINDOWS:
            try:
                r = subprocess.run(
                    ["net", "accounts"],
                    capture_output=True, text=True, timeout=15,
                    creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
                )
                out = r.stdout or ""
                # Parse minimum password length if present
                min_len = None
                for line in out.splitlines():
                    if "length" in line.lower() or "lunghezza" in line.lower():
                        digits = "".join(ch for ch in line if ch.isdigit())
                        if digits:
                            min_len = int(digits)
                            break
                if min_len is not None:
                    if min_len < config.MIN_PASSWORD_LENGTH:
                        return HardeningFinding(
                            "Password policy", "fail",
                            f"Minimum password length is {min_len} (recommended >= {config.MIN_PASSWORD_LENGTH})",
                            "high",
                        )
                    return HardeningFinding(
                        "Password policy", "ok",
                        f"Minimum password length is {min_len}",
                    )
                return HardeningFinding(
                    "Password policy", "warn",
                    "Could not parse policy; ensure complex passwords are enforced",
                    "medium",
                )
            except Exception as exc:
                return HardeningFinding("Password policy", "unknown", str(exc))
        return HardeningFinding(
            "Password policy", "warn",
            f"Ensure PAM/password quality enforces length >= {config.MIN_PASSWORD_LENGTH}",
            "medium",
        )

    def check_vulnerable_software(self) -> HardeningFinding:
        """Heuristic: flag known EOL / high-risk process names if running."""
        risky_names = {"winrar.exe", "adobe reader.exe", "java.exe", "flashplayer.exe"}
        found = []
        for proc in psutil.process_iter(["name"]):
            try:
                name = (proc.info.get("name") or "").lower()
                if name in risky_names:
                    found.append(name)
            except (psutil.Error, OSError):
                continue
        if found:
            return HardeningFinding(
                "Vulnerable software", "warn",
                f"Potentially outdated software processes: {', '.join(sorted(set(found)))}",
                "medium",
            )
        return HardeningFinding("Vulnerable software", "ok", "No obvious EOL software processes detected")


hardening_checker = HardeningChecker()
