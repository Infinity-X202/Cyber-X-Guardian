"""
Cyber X Guardian — Centralized configuration (Version 0.1).

All modules MUST import settings from here. Do not hardcode paths or thresholds.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
QUARANTINE_DIR = DATA_DIR / "quarantine"
LOG_DIR = DATA_DIR / "logs"
REPORT_DIR = BASE_DIR / "reports" / "output"
RECOVERY_BACKUP_DIR = DATA_DIR / "recovery_backups"
DATABASE_PATH = BASE_DIR / "database" / "security.db"
RULES_DIR = BASE_DIR / "rules"
YARA_RULES_DIR = RULES_DIR / "yara"
IOC_DB_PATH = RULES_DIR / "ioc" / "ioc_database.json"
ASSETS_DIR = BASE_DIR / "assets"

for _path in (
    DATA_DIR, QUARANTINE_DIR, LOG_DIR, REPORT_DIR,
    RECOVERY_BACKUP_DIR, DATABASE_PATH.parent, ASSETS_DIR,
):
    _path.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------
APP_NAME = "Cyber X Guardian"
APP_VERSION = "0.3.1"
APP_ORG = "CyberX Security"
APP_CODENAME = "Auto Pilot"

# ---------------------------------------------------------------------------
# Monitoring / Process risk scoring weights
# ---------------------------------------------------------------------------
PROCESS_POLL_INTERVAL = 2.0
NETWORK_POLL_INTERVAL = 3.0
FILE_WATCH_RECURSIVE = True
CPU_ANOMALY_THRESHOLD = 85.0
RAM_ANOMALY_THRESHOLD = 80.0

# Risk score additives (0–100 scale after capping)
RISK_WEIGHT_UNSIGNED = 30
RISK_WEIGHT_TEMP_FOLDER = 20
RISK_WEIGHT_HIGH_CPU = 10
RISK_WEIGHT_UNKNOWN_LOCATION = 20
RISK_WEIGHT_SUSPICIOUS_NAME = 35
RISK_WEIGHT_HIGH_RAM = 10
RISK_WEIGHT_MASQUERADE = 25

# Risk bands
RISK_BAND_LOW_MAX = 30
RISK_BAND_MEDIUM_MAX = 70  # 31–70 MEDIUM, 71–100 HIGH

SUSPICIOUS_PROCESS_NAMES = {
    "mimikatz", "procdump", "psexec", "pwdump", "lazagne",
    "keylogger", "nc.exe", "ncat", "cobaltstrike", "beacon",
    "meterpreter", "reverse_shell",
}

SUSPICIOUS_PATHS = [
    os.environ.get("TEMP", "/tmp"),
    os.environ.get("TMP", "/tmp"),
    str(Path.home() / "Downloads"),
    str(Path.home() / "AppData" / "Local" / "Temp") if sys.platform == "win32" else "/tmp",
]

# Trusted roots (reduce "unknown location" score)
TRUSTED_PATH_PREFIXES = []
if sys.platform == "win32":
    windir = os.environ.get("WINDIR", r"C:\Windows")
    TRUSTED_PATH_PREFIXES = [
        windir.lower(),
        os.environ.get("PROGRAMFILES", r"C:\Program Files").lower(),
        os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)").lower(),
    ]
else:
    TRUSTED_PATH_PREFIXES = ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/lib"]

CRITICAL_PATHS = [
    str(Path(os.environ.get("WINDIR", "C:/Windows")) / "System32") if sys.platform == "win32" else "/etc",
    str(Path(os.environ.get("WINDIR", "C:/Windows")) / "SysWOW64") if sys.platform == "win32" else "/usr/bin",
]

# ---------------------------------------------------------------------------
# Ransomware protection
# ---------------------------------------------------------------------------
RANSOMWARE_FILE_THRESHOLD = 15
RANSOMWARE_TIME_WINDOW = 10.0
RANSOMWARE_EXTENSIONS = {
    ".encrypted", ".locked", ".crypto", ".crypt", ".enc",
    ".aaa", ".abc", ".xyz", ".zzz", ".locky", ".cerber",
    ".wannacry", ".wcry", ".wncry", ".zepto", ".odin",
}

# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------
ENABLE_THREAT_INTEL = False
THREAT_INTEL_API_URL = ""
THREAT_INTEL_API_KEY = ""
LOCAL_IP_BLACKLIST = RULES_DIR / "ioc" / "ip_blacklist.txt"
SUSPICIOUS_PORTS = {4444, 5555, 6666, 1337, 31337, 8081, 4443, 9050}

# ---------------------------------------------------------------------------
# Quarantine
# ---------------------------------------------------------------------------
QUARANTINE_ENCRYPT = True
QUARANTINE_KEY_FILE = DATA_DIR / ".quarantine_key"

# ---------------------------------------------------------------------------
# Response
# ---------------------------------------------------------------------------
REQUIRE_CONFIRMATION_CRITICAL = True
AUTO_QUARANTINE_HIGH_RISK = True
AUTO_KILL_RANSOMWARE = True

# ---------------------------------------------------------------------------
# AI Assistant
# ---------------------------------------------------------------------------
AI_ENABLED = True
AI_USE_LOCAL_ONLY = True
AI_API_URL = ""
AI_API_KEY = ""

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
LOG_LEVEL = "INFO"
LOG_MAX_BYTES = 10 * 1024 * 1024
LOG_BACKUP_COUNT = 5
SECURITY_LOG_FILE = LOG_DIR / "security_events.log"

# ---------------------------------------------------------------------------
# Hardening
# ---------------------------------------------------------------------------
MIN_PASSWORD_LENGTH = 12
CHECK_FIREWALL = True
CHECK_UPDATES = True

# ---------------------------------------------------------------------------
# Emergency Security Scan & Recovery
# ---------------------------------------------------------------------------
EMERGENCY_AUTO_QUARANTINE_HIGH = False  # used by interactive emergency scan
AUTOPILOT_ENABLED_DEFAULT = True
AUTOPILOT_CLEANUP = True
AUTOPILOT_KILL_TEMP_PROCESSES = True
AUTOPILOT_DISABLE_STARTUP = True
AUTOPILOT_QUARANTINE = True
EMERGENCY_MAX_FILES_PER_DIR = 150
EMERGENCY_SCAN_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".com",
}
# Paths that must NEVER be deleted or quarantined automatically
PROTECTED_SYSTEM_PREFIXES = []
if sys.platform == "win32":
    _windir = os.environ.get("WINDIR", r"C:\Windows")
    PROTECTED_SYSTEM_PREFIXES = [
        _windir.lower(),
        (os.environ.get("SYSTEMDRIVE", "C:") + r"\Program Files").lower(),
        (os.environ.get("SYSTEMDRIVE", "C:") + r"\Program Files (x86)").lower(),
        (os.environ.get("SYSTEMDRIVE", "C:") + r"\ProgramData\Microsoft").lower(),
    ]
else:
    PROTECTED_SYSTEM_PREFIXES = [
        "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/lib", "/usr/lib", "/boot", "/etc",
    ]

# ---------------------------------------------------------------------------
# Platform
# ---------------------------------------------------------------------------
IS_WINDOWS = sys.platform == "win32"
IS_LINUX = sys.platform.startswith("linux")
