"""
Emergency Security Scan & PC Recovery Mode.

Modules:
  emergency_scanner — orchestrator
  malware_check     — suspicious files / IOC
  process_audit     — running processes
  startup_audit     — persistence
  startup_disable   — disable startup with backup (V0.3)
  browser_audit     — Chrome / Edge / Firefox
  system_cleanup    — safe temp cleanup + preview wizard (V0.3)
  recovery_report   — JSON / PDF
"""

from recovery.autopilot import AutoPilot, AutopilotResult, autopilot
from recovery.emergency_scanner import EmergencyScanner, EmergencyScanResult, emergency_scanner
from recovery.models import Finding
from recovery.startup_disable import StartupManager, startup_manager
from recovery.system_cleanup import SystemCleanup, system_cleanup

__all__ = [
    "AutoPilot",
    "AutopilotResult",
    "autopilot",
    "EmergencyScanner",
    "EmergencyScanResult",
    "emergency_scanner",
    "Finding",
    "StartupManager",
    "startup_manager",
    "SystemCleanup",
    "system_cleanup",
]
