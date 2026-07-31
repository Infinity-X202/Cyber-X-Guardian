"""
Startup disable / restore with backup and explicit confirmation (V0.3).

Supports:
  * Startup folder shortcuts
  * Registry Run / RunOnce values
  * Scheduled tasks (disable)
  * Linux XDG autostart .desktop (move aside)

Services are NOT auto-disabled (too risky) — reported as manual-only.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import config
from recovery.models import Finding, is_protected_path
from recovery.startup_audit import StartupAuditor

logger = logging.getLogger(__name__)


@dataclass
class StartupDisableResult:
    success: bool
    message: str
    backup_path: str = ""
    source: str = ""
    name: str = ""
    reversible: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class StartupManager:
    """List, disable and restore startup persistence entries safely."""

    def __init__(self) -> None:
        self.auditor = StartupAuditor()
        self.backup_root = config.RECOVERY_BACKUP_DIR / "startup"
        self.backup_root.mkdir(parents=True, exist_ok=True)

    def list_entries(self, min_score: int = 0) -> list[Finding]:
        findings = self.auditor.audit()
        return [f for f in findings if f.risk_score >= min_score]

    def disable(
        self,
        finding: Finding,
        *,
        confirm: bool = False,
    ) -> StartupDisableResult:
        if not confirm:
            return StartupDisableResult(
                False,
                "Disabilitazione annullata: conferma richiesta.",
                source=(finding.details or {}).get("source", ""),
                name=finding.name,
            )

        source = (finding.details or {}).get("source", "")
        if source == "service":
            return StartupDisableResult(
                False,
                "I servizi Windows non vengono disabilitati automaticamente. "
                "Usa services.msc manualmente dopo verifica.",
                source=source,
                name=finding.name,
                reversible=False,
            )

        if source == "registry":
            return self._disable_registry(finding)
        if source in ("startup_folder", "xdg_autostart"):
            return self._disable_startup_file(finding)
        if source == "scheduled_task":
            return self._disable_scheduled_task(finding)
        return StartupDisableResult(
            False,
            f"Sorgente non supportata per disable automatico: {source or 'unknown'}",
            source=source,
            name=finding.name,
        )

    def restore_from_backup(self, backup_json: str | Path) -> StartupDisableResult:
        path = Path(backup_json)
        if not path.exists():
            return StartupDisableResult(False, f"Backup non trovato: {path}")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return StartupDisableResult(False, f"Backup illegibile: {exc}")

        source = data.get("source", "")
        if source == "registry":
            return self._restore_registry(data)
        if source in ("startup_folder", "xdg_autostart"):
            return self._restore_startup_file(data)
        if source == "scheduled_task":
            return self._restore_scheduled_task(data)
        return StartupDisableResult(False, f"Restore non supportato per {source}")

    # ------------------------------------------------------------------
    # Registry
    # ------------------------------------------------------------------
    def _disable_registry(self, finding: Finding) -> StartupDisableResult:
        if not config.IS_WINDOWS:
            return StartupDisableResult(False, "Registry solo su Windows")
        try:
            import winreg
        except ImportError:
            return StartupDisableResult(False, "winreg non disponibile")

        location = (finding.details or {}).get("location", "")
        name = finding.name
        mapping = {
            "HKCU Run": (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            "HKLM Run": (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            "HKLM RunOnce": (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            "HKCU RunOnce": (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        }
        if location not in mapping:
            return StartupDisableResult(False, f"Chiave registry sconosciuta: {location}", name=name)

        hive, subkey = mapping[location]
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_ALL_ACCESS) as key:
                value, regtype = winreg.QueryValueEx(key, name)
                stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                bak = self.backup_root / f"registry_{name}_{stamp}.json"
                payload = {
                    "source": "registry",
                    "location": location,
                    "hive": location.split()[0],
                    "subkey": subkey,
                    "name": name,
                    "value": value,
                    "regtype": int(regtype),
                    "path": finding.path,
                }
                bak.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                winreg.DeleteValue(key, name)
            logger.info("Disabled registry startup %s (%s)", name, location)
            return StartupDisableResult(
                True,
                f"Voce registry «{name}» disabilitata.",
                backup_path=str(bak),
                source="registry",
                name=name,
            )
        except FileNotFoundError:
            return StartupDisableResult(False, f"Valore registry non trovato: {name}", name=name)
        except OSError as exc:
            return StartupDisableResult(False, f"Errore registry: {exc}", name=name)

    def _restore_registry(self, data: dict) -> StartupDisableResult:
        try:
            import winreg
        except ImportError:
            return StartupDisableResult(False, "winreg non disponibile")
        mapping = {
            "HKCU": winreg.HKEY_CURRENT_USER,
            "HKLM": winreg.HKEY_LOCAL_MACHINE,
        }
        hive = mapping.get(data.get("hive", ""))
        if hive is None:
            return StartupDisableResult(False, "Hive non valido nel backup")
        try:
            with winreg.OpenKey(hive, data["subkey"], 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, data["name"], 0, data["regtype"], data["value"])
            return StartupDisableResult(
                True,
                f"Ripristinata voce registry «{data['name']}».",
                source="registry",
                name=data["name"],
            )
        except OSError as exc:
            return StartupDisableResult(False, f"Restore registry fallito: {exc}")

    # ------------------------------------------------------------------
    # Startup folder / desktop files
    # ------------------------------------------------------------------
    def _disable_startup_file(self, finding: Finding) -> StartupDisableResult:
        src = Path(finding.path)
        if not src.exists():
            return StartupDisableResult(False, f"File non trovato: {src}", name=finding.name)
        if is_protected_path(str(src)) and "startup" not in str(src).lower() and "autostart" not in str(src).lower():
            return StartupDisableResult(
                False,
                "Percorso protetto: disable rifiutato.",
                name=finding.name,
            )
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest_dir = self.backup_root / "files"
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / f"{src.name}.{stamp}.bak"
        meta = self.backup_root / f"file_{src.stem}_{stamp}.json"
        try:
            shutil.move(str(src), str(dest))
            payload = {
                "source": (finding.details or {}).get("source", "startup_folder"),
                "original_path": str(src),
                "backup_file": str(dest),
                "name": finding.name,
            }
            meta.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            return StartupDisableResult(
                True,
                f"Spostato in backup: {src.name}",
                backup_path=str(meta),
                source=payload["source"],
                name=finding.name,
            )
        except OSError as exc:
            return StartupDisableResult(False, f"Move fallita: {exc}", name=finding.name)

    def _restore_startup_file(self, data: dict) -> StartupDisableResult:
        bak = Path(data.get("backup_file", ""))
        original = Path(data.get("original_path", ""))
        if not bak.exists():
            return StartupDisableResult(False, "File di backup mancante")
        try:
            original.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(bak), str(original))
            return StartupDisableResult(
                True,
                f"Ripristinato {original}",
                source=data.get("source", ""),
                name=data.get("name", ""),
            )
        except OSError as exc:
            return StartupDisableResult(False, f"Restore file fallito: {exc}")

    # ------------------------------------------------------------------
    # Scheduled tasks
    # ------------------------------------------------------------------
    def _disable_scheduled_task(self, finding: Finding) -> StartupDisableResult:
        if not config.IS_WINDOWS:
            return StartupDisableResult(False, "Scheduled tasks solo su Windows")
        task_path = (finding.details or {}).get("location", "") or finding.path
        # location like "Scheduled Task: \Foo\Bar"
        task_name = task_path.replace("Scheduled Task:", "").strip()
        if not task_name:
            task_name = finding.path
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        bak = self.backup_root / f"task_{finding.name}_{stamp}.json"
        bak.write_text(
            json.dumps(
                {
                    "source": "scheduled_task",
                    "task_name": task_name,
                    "name": finding.name,
                    "action": "disable",
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        try:
            result = subprocess.run(
                ["schtasks", "/Change", "/TN", task_name, "/Disable"],
                capture_output=True,
                text=True,
                timeout=30,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
            )
            if result.returncode != 0:
                return StartupDisableResult(
                    False,
                    f"schtasks disable fallito: {(result.stderr or result.stdout or '').strip()}",
                    backup_path=str(bak),
                    source="scheduled_task",
                    name=finding.name,
                )
            return StartupDisableResult(
                True,
                f"Task disabilitato: {task_name}",
                backup_path=str(bak),
                source="scheduled_task",
                name=finding.name,
            )
        except Exception as exc:
            return StartupDisableResult(False, f"Errore schtasks: {exc}", name=finding.name)

    def _restore_scheduled_task(self, data: dict) -> StartupDisableResult:
        task_name = data.get("task_name", "")
        if not task_name:
            return StartupDisableResult(False, "task_name mancante nel backup")
        try:
            result = subprocess.run(
                ["schtasks", "/Change", "/TN", task_name, "/Enable"],
                capture_output=True,
                text=True,
                timeout=30,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
            )
            if result.returncode != 0:
                return StartupDisableResult(
                    False,
                    f"Enable fallito: {(result.stderr or result.stdout or '').strip()}",
                    source="scheduled_task",
                    name=data.get("name", ""),
                )
            return StartupDisableResult(
                True,
                f"Task riabilitato: {task_name}",
                source="scheduled_task",
                name=data.get("name", ""),
            )
        except Exception as exc:
            return StartupDisableResult(False, f"Errore enable: {exc}")


startup_manager = StartupManager()
