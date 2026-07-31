# Cyber X Guardian — Changelog

## v0.3.1 — Auto Pilot (2026-07-30)

### Added
- **AUTO PILOT** mode: scan + quarantine Temp threats + disable risky startup + kill temp processes + cleanup
- CLI: `python main.py --autopilot`
- GUI button **AUTO PILOT**
- DB auto-rebuild on corruption; journal mode DELETE for stability

### Safety
- Downloads/Desktop not bulk-quarantined (only extreme HIGH)
- Allowlist for OneDrive/Signal/etc.
- Services never auto-disabled

## v0.3.0 — Guided Remediation (2026-07-30)

### Added
- AI Remediation Analyzer (`ai_assistant/analyzer.py`) with step-by-step plans
- Startup Manager disable/restore with backup (`recovery/startup_disable.py`)
- Cleanup Wizard with preview (`SystemCleanup.preview` / `apply`)
- GUI pages: **Remediation**, **Startup**, **Cleanup**
- CLI: `--startup-audit`, `--cleanup-preview`

### Safety
- Startup disable always requires confirmation + JSON backup
- Cleanup deletes only under safe temp/cache roots after confirm
- Services never auto-disabled

## v0.2.0 — Emergency Recovery (2026-07-30)

### Added
- `recovery/` package: emergency scanner, malware check, process/startup/browser audit, cleanup, reports
- CLI: `python main.py --emergency-scan` (+ `--quarantine` / `--yes`)
- GUI page **Emergency Scan** + sidebar button
- Safe quarantine with pre-backup under `data/recovery_backups/`
- Reports: `security_report.json` + `CyberX_Security_Report.pdf`

### Safety
- Protected system paths never auto-quarantined/deleted
- Quarantine instead of permanent delete
- Confirmation required for quarantine mode

## v0.1.0 — Foundation (2026-07-29)

### Completed
- Project structure aligned to modular EDR layout
- Centralized `config.py` (risk weights, paths, `security.db`)
- SQLite `events` table + JSON export
- Core Engine (`engine.py`) with service lifecycle
- Event Manager (`event_manager.py`) + SecurityEvent API
- Core logger (`logger.py`)
- Risk scoring (`risk_score.py`) — unsigned/temp/CPU/unknown location
- Process Monitor with psutil + scored events
- PyQt6 Dashboard V0.1 (Dashboard, Live Monitor, Processes, Scanner, Reports)
- Unit tests (`tests/test_v01_foundation.py`) — 10/10 passing

### Next (V0.4)
- One-click remediation playbooks
- Scheduled task deep inspection (/v on demand)
- Browser extension removal helper
