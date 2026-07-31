"""
Browser Security Check (Chrome / Edge / Firefox) — V1 basic audit.

Checks for unusual proxy settings, unexpected homepage preferences and
extension folders that look suspicious. Read-only; no automatic removal.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from pathlib import Path
from typing import Optional

import config
from recovery.models import Finding

logger = logging.getLogger(__name__)

SUSPICIOUS_EXTENSION_TOKENS = (
    "proxy", "vpn-free", "coupon", "adware", "miner", "crypto", "hijack",
)


class BrowserAuditor:
    def audit(self) -> list[Finding]:
        findings: list[Finding] = []
        if config.IS_WINDOWS:
            local = Path(os.environ.get("LOCALAPPDATA", ""))
            roaming = Path(os.environ.get("APPDATA", ""))
            findings.extend(self._audit_chromium(local / "Google" / "Chrome" / "User Data", "Chrome"))
            findings.extend(self._audit_chromium(local / "Microsoft" / "Edge" / "User Data", "Edge"))
            findings.extend(self._audit_firefox(roaming / "Mozilla" / "Firefox" / "Profiles", "Firefox"))
        else:
            home = Path.home()
            findings.extend(self._audit_chromium(home / ".config" / "google-chrome", "Chrome"))
            findings.extend(self._audit_chromium(home / ".config" / "microsoft-edge", "Edge"))
            findings.extend(self._audit_firefox(home / ".mozilla" / "firefox", "Firefox"))
        return findings

    def _audit_chromium(self, user_data: Path, browser: str) -> list[Finding]:
        findings: list[Finding] = []
        if not user_data.exists():
            return findings

        # Preferences (Default profile)
        for profile in ("Default", "Profile 1", "Profile 2"):
            prefs_path = user_data / profile / "Preferences"
            if not prefs_path.exists():
                continue
            try:
                prefs = json.loads(prefs_path.read_text(encoding="utf-8", errors="ignore"))
            except (OSError, json.JSONDecodeError):
                continue

            # Proxy
            proxy = (prefs.get("proxy") or {})
            mode = str(proxy.get("mode") or "")
            server = str(proxy.get("server") or "")
            if mode and mode not in ("system", "direct", ""):
                findings.append(
                    Finding(
                        category="browser",
                        name=f"{browser} proxy",
                        path=str(prefs_path),
                        reason=f"Non-default proxy mode '{mode}'" + (f" server={server}" if server else ""),
                        risk="HIGH" if server else "MEDIUM",
                        risk_score=75 if server else 45,
                        recommended_action="Review proxy settings",
                        details={"browser": browser, "profile": profile},
                    )
                )

            # Homepage / startup URLs
            session = prefs.get("session") or {}
            startup_urls = session.get("startup_urls") or []
            homepage = (prefs.get("homepage") or "")
            for url in list(startup_urls) + ([homepage] if homepage else []):
                u = str(url).lower()
                if any(t in u for t in ("search-", "redirect", "track", "ad.", "lucky")):
                    findings.append(
                        Finding(
                            category="browser",
                            name=f"{browser} homepage/startup",
                            path=str(prefs_path),
                            reason=f"Suspicious startup/homepage URL: {url}",
                            risk="MEDIUM",
                            risk_score=50,
                            recommended_action="Reset homepage",
                            details={"browser": browser, "url": url},
                        )
                    )

            # Extensions folder names
            ext_dir = user_data / profile / "Extensions"
            if ext_dir.exists():
                try:
                    for ext in ext_dir.iterdir():
                        if not ext.is_dir():
                            continue
                        # Check manifest names in version subdirs
                        for ver in ext.iterdir():
                            manifest = ver / "manifest.json"
                            if not manifest.exists():
                                continue
                            try:
                                data = json.loads(manifest.read_text(encoding="utf-8", errors="ignore"))
                                name = str(data.get("name") or ext.name).lower()
                                if any(t in name for t in SUSPICIOUS_EXTENSION_TOKENS):
                                    findings.append(
                                        Finding(
                                            category="browser",
                                            name=str(data.get("name") or ext.name),
                                            path=str(manifest),
                                            reason="Extension name matches suspicious tokens",
                                            risk="HIGH",
                                            risk_score=72,
                                            recommended_action="Disable / remove extension (manual)",
                                            details={"browser": browser, "extension_id": ext.name},
                                        )
                                    )
                            except (OSError, json.JSONDecodeError):
                                continue
                            break
                except OSError:
                    pass
        return findings

    def _audit_firefox(self, profiles_root: Path, browser: str) -> list[Finding]:
        findings: list[Finding] = []
        if not profiles_root.exists():
            return findings
        try:
            for profile in profiles_root.iterdir():
                if not profile.is_dir():
                    continue
                prefs = profile / "prefs.js"
                if not prefs.exists():
                    continue
                try:
                    text = prefs.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                if "network.proxy.type" in text and 'user_pref("network.proxy.type", 0)' not in text:
                    # Any non-direct proxy preference line
                    for line in text.splitlines():
                        if "network.proxy.type" in line and ", 0)" not in line:
                            findings.append(
                                Finding(
                                    category="browser",
                                    name=f"{browser} proxy",
                                    path=str(prefs),
                                    reason=f"Custom proxy preference: {line.strip()[:120]}",
                                    risk="MEDIUM",
                                    risk_score=55,
                                    recommended_action="Review Firefox proxy settings",
                                    details={"browser": browser},
                                )
                            )
                            break
                if "browser.startup.homepage" in text:
                    for line in text.splitlines():
                        if "browser.startup.homepage" in line:
                            low = line.lower()
                            if any(t in low for t in ("search-", "redirect", "track")):
                                findings.append(
                                    Finding(
                                        category="browser",
                                        name=f"{browser} homepage",
                                        path=str(prefs),
                                        reason=f"Suspicious homepage: {line.strip()[:120]}",
                                        risk="MEDIUM",
                                        risk_score=50,
                                        recommended_action="Reset homepage",
                                        details={"browser": browser},
                                    )
                                )
        except OSError:
            pass
        return findings
