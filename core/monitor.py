"""
Real-time system / process monitoring (V0.1 focus: Process Monitor).

Uses psutil for:
* active process inventory
* new process detection
* executable path
* CPU / RAM consumption
* digital signature (best-effort)

Risk scoring is delegated to ``core.risk_score``.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from pathlib import Path
from typing import Callable, Optional, Set

import psutil
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

import config
from core.event_manager import EventType, RiskLevel, SecurityEvent, ThreatType, event_manager
from core.risk_score import score_process
from utils.hash_utils import sha256_file
from utils.signature import get_file_signature

logger = logging.getLogger(__name__)


class _CriticalFileHandler(FileSystemEventHandler):
    def __init__(self, on_event: Callable[[SecurityEvent], None]) -> None:
        super().__init__()
        self._on_event = on_event

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        src = getattr(event, "src_path", "") or ""
        dest = getattr(event, "dest_path", None)
        risk = RiskLevel.MEDIUM
        reason = f"File event '{event.event_type}' on critical path: {src}"
        if event.event_type in ("deleted", "moved"):
            risk = RiskLevel.HIGH
            reason = f"Critical file {event.event_type}: {src}" + (f" -> {dest}" if dest else "")

        self._on_event(
            SecurityEvent(
                type=EventType.FILE,
                risk=risk,
                description=reason,
                title=f"File {event.event_type}",
                file_path=src,
                file_hash=sha256_file(src) if Path(src).is_file() else None,
                module="monitor",
            )
        )


class SystemMonitor:
    """
    Continuous host monitoring loop.

    V0.1 delivers a full Process Monitor; additional sensors (startup, services,
    PowerShell, registry, files) remain available for later steps.
    """

    def __init__(self) -> None:
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._known_pids: Set[int] = set()
        self._observer: Optional[Observer] = None
        self._startup_snapshot: Set[str] = set()
        self._ps_baseline: Set[int] = set()
        self._emit_info_processes = False  # reduce noise; score>0 always emitted

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._known_pids = {p.pid for p in psutil.process_iter()}
        self._startup_snapshot = self._read_startup_entries()
        self._ps_baseline = {
            p.pid
            for p in psutil.process_iter(["name"])
            if (p.info.get("name") or "").lower()
            in ("powershell.exe", "pwsh.exe", "powershell")
        }
        self._start_file_watcher()
        self._thread = threading.Thread(target=self._loop, name="CXG-Monitor", daemon=True)
        self._thread.start()
        logger.info("System monitor started (process monitoring active)")

    def stop(self) -> None:
        self._running = False
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=3)
            self._observer = None
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None
        logger.info("System monitor stopped")

    @property
    def is_running(self) -> bool:
        return self._running

    def list_processes(self, *, check_signature: bool = False) -> list[dict]:
        """Return a snapshot of active processes for dashboard / CLI."""
        rows: list[dict] = []
        for proc in psutil.process_iter(
            ["pid", "name", "exe", "cpu_percent", "memory_percent"]
        ):
            try:
                info = proc.info
                exe = info.get("exe") or ""
                sig = get_file_signature(exe) if (check_signature and exe) else None
                assessment = score_process(
                    name=info.get("name") or "",
                    path=exe,
                    signature=sig,
                    cpu_percent=float(info.get("cpu_percent") or 0),
                    ram_percent=float(info.get("memory_percent") or 0),
                )
                rows.append(
                    {
                        "pid": info["pid"],
                        "name": info.get("name"),
                        "path": exe,
                        "cpu": info.get("cpu_percent") or 0,
                        "ram": info.get("memory_percent") or 0,
                        "signature": sig,
                        "risk_score": assessment.score,
                        "risk": assessment.level.value,
                        "factors": assessment.factors,
                    }
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return rows

    def _loop(self) -> None:
        while self._running:
            try:
                self._check_processes()
                self._check_startup()
                if config.IS_WINDOWS:
                    self._check_services()
                    self._check_registry_autoruns()
                self._check_powershell()
            except Exception:
                logger.exception("Monitor loop error")
            time.sleep(config.PROCESS_POLL_INTERVAL)

    def _emit(self, event: SecurityEvent) -> None:
        event_manager.publish(event)

    # ------------------------------------------------------------------
    # Process monitoring + risk scoring
    # ------------------------------------------------------------------
    def _check_processes(self) -> None:
        current: Set[int] = set()
        for proc in psutil.process_iter(
            ["pid", "name", "exe", "cpu_percent", "memory_percent"]
        ):
            try:
                info = proc.info
                pid = info["pid"]
                current.add(pid)
                name = info.get("name") or ""
                exe = info.get("exe") or ""
                cpu = float(info.get("cpu_percent") or 0.0)
                mem = float(info.get("memory_percent") or 0.0)

                if pid not in self._known_pids:
                    self._analyze_new_process(pid, name, exe, cpu, mem)
                elif cpu >= config.CPU_ANOMALY_THRESHOLD or mem >= config.RAM_ANOMALY_THRESHOLD:
                    sig = get_file_signature(exe) if exe else None
                    assessment = score_process(
                        name=name, path=exe, signature=sig, cpu_percent=cpu, ram_percent=mem
                    )
                    if assessment.score >= config.RISK_BAND_LOW_MAX:
                        self._emit(
                            SecurityEvent(
                                type=EventType.PROCESS,
                                risk=assessment.level,
                                description="; ".join(assessment.factors)
                                or f"Resource anomaly CPU={cpu:.1f}% RAM={mem:.1f}%",
                                title=f"High resource usage: {name}",
                                process_name=name,
                                process_pid=pid,
                                process_path=exe,
                                digital_signature=sig,
                                risk_score=assessment.score,
                                score_breakdown=assessment.factors,
                                module="monitor",
                                threat_type=ThreatType.ANOMALOUS_RESOURCE,
                                metadata={"cpu": cpu, "ram": mem},
                            )
                        )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        self._known_pids = current

    def _analyze_new_process(
        self,
        pid: int,
        name: str,
        exe: str,
        cpu: float = 0.0,
        mem: float = 0.0,
    ) -> None:
        sig = get_file_signature(exe) if exe else None
        assessment = score_process(
            name=name,
            path=exe,
            signature=sig,
            cpu_percent=cpu,
            ram_percent=mem,
        )

        # Skip pure-zero noise unless explicitly enabled
        if assessment.score == 0 and not self._emit_info_processes:
            return

        description = (
            "; ".join(assessment.factors)
            if assessment.factors
            else "New process started"
        )
        self._emit(
            SecurityEvent(
                type="PROCESS",
                risk=assessment.level,
                description=description,
                title=f"New process: {name or pid}",
                process_name=name,
                process_pid=pid,
                process_path=exe,
                file_path=exe or None,
                file_hash=sha256_file(exe) if exe and Path(exe).is_file() else None,
                digital_signature=sig,
                risk_score=assessment.score,
                score_breakdown=assessment.factors,
                module="monitor",
            )
        )

    # ------------------------------------------------------------------
    # File watcher / startup / services / registry / PowerShell
    # ------------------------------------------------------------------
    def _start_file_watcher(self) -> None:
        paths = [p for p in config.CRITICAL_PATHS if Path(p).exists()]
        downloads = Path.home() / "Downloads"
        if downloads.exists():
            paths.append(str(downloads))
        if not paths:
            return
        handler = _CriticalFileHandler(self._emit)
        self._observer = Observer()
        for p in paths:
            try:
                self._observer.schedule(handler, p, recursive=False)
            except OSError as exc:
                logger.warning("Cannot watch %s: %s", p, exc)
        self._observer.start()

    def _read_startup_entries(self) -> Set[str]:
        entries: Set[str] = set()
        if config.IS_WINDOWS:
            startup_dirs = [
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
            for d in startup_dirs:
                if d.exists():
                    for item in d.iterdir():
                        entries.add(str(item))
        else:
            for autostart in (
                Path.home() / ".config" / "autostart",
                Path("/etc/xdg/autostart"),
            ):
                if autostart.exists():
                    for item in autostart.iterdir():
                        entries.add(str(item))
        return entries

    def _check_startup(self) -> None:
        current = self._read_startup_entries()
        for entry in current - self._startup_snapshot:
            self._emit(
                SecurityEvent(
                    type=EventType.STARTUP,
                    risk="HIGH",
                    description=f"Program added to autostart: {entry}",
                    title="New startup entry",
                    file_path=entry,
                    risk_score=75,
                    module="monitor",
                )
            )
        self._startup_snapshot = current

    def _check_services(self) -> None:
        if not config.IS_WINDOWS:
            return
        try:
            for svc in psutil.win_service_iter():
                try:
                    info = svc.as_dict()
                    name = (info.get("name") or "").lower()
                    binpath = (info.get("binpath") or "").lower()
                    if any(s.lower() in binpath for s in config.SUSPICIOUS_PATHS if s):
                        self._emit(
                            SecurityEvent(
                                type=EventType.SERVICE,
                                risk="HIGH",
                                description=f"Service binary in unusual path: {info.get('binpath')}",
                                title=f"Suspicious service: {info.get('name')}",
                                process_path=info.get("binpath"),
                                risk_score=80,
                                module="monitor",
                            )
                        )
                    if any(s in name for s in config.SUSPICIOUS_PROCESS_NAMES):
                        self._emit(
                            SecurityEvent(
                                type=EventType.SERVICE,
                                risk="CRITICAL",
                                description="Service name matches known malware tooling",
                                title=f"Malicious service name: {info.get('name')}",
                                process_path=info.get("binpath"),
                                risk_score=95,
                                module="monitor",
                            )
                        )
                except (psutil.Error, OSError):
                    continue
        except Exception:
            logger.debug("Service enumeration unavailable", exc_info=True)

    def _check_registry_autoruns(self) -> None:
        if not config.IS_WINDOWS:
            return
        try:
            import winreg
        except ImportError:
            return
        run_keys = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ]
        for hive, subkey in run_keys:
            try:
                with winreg.OpenKey(hive, subkey) as key:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                            i += 1
                            val_lower = str(value).lower()
                            if any(s.lower() in val_lower for s in config.SUSPICIOUS_PATHS if s):
                                self._emit(
                                    SecurityEvent(
                                        type=EventType.REGISTRY,
                                        risk="HIGH",
                                        description=f"Autorun points to suspicious path: {value}",
                                        title=f"Suspicious Run key: {name}",
                                        file_path=str(value),
                                        risk_score=80,
                                        module="monitor",
                                        metadata={"registry_key": subkey, "value_name": name},
                                    )
                                )
                        except OSError:
                            break
            except OSError:
                continue

    def _check_powershell(self) -> None:
        current_ps: Set[int] = set()
        for proc in psutil.process_iter(["pid", "name", "cmdline", "exe"]):
            try:
                name = (proc.info.get("name") or "").lower()
                if name not in ("powershell.exe", "pwsh.exe", "powershell"):
                    continue
                pid = proc.info["pid"]
                current_ps.add(pid)
                if pid in self._ps_baseline:
                    continue
                cmdline = " ".join(proc.info.get("cmdline") or [])
                risk = RiskLevel.MEDIUM
                score = 40
                reasons = ["New PowerShell process started"]
                suspicious_flags = (
                    "-enc",
                    "-encodedcommand",
                    "-nop",
                    "-w hidden",
                    "-windowstyle hidden",
                    "bypass",
                    "frombase64string",
                    "iex(",
                    "invoke-expression",
                    "downloadstring",
                )
                hits = [f for f in suspicious_flags if f in cmdline.lower()]
                if hits:
                    risk = RiskLevel.CRITICAL
                    score = 95
                    reasons = [f"Anomalous PowerShell flags: {', '.join(hits)}"]
                self._emit(
                    SecurityEvent(
                        type=EventType.POWERSHELL,
                        risk=risk,
                        description="; ".join(reasons),
                        title="PowerShell activity",
                        process_name=name,
                        process_pid=pid,
                        process_path=proc.info.get("exe"),
                        risk_score=score,
                        module="monitor",
                        metadata={"cmdline": cmdline[:500]},
                    )
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        self._ps_baseline = current_ps


# Alias used by docs / future imports
ProcessMonitor = SystemMonitor
