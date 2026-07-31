#!/usr/bin/env python3
"""
Cyber X Guardian — Endpoint Detection & Response

Usage:
  python main.py                    # GUI dashboard
  python main.py --cli              # Headless monitoring
  python main.py --scan PATH        # On-demand scan
  python main.py --emergency-scan   # Full emergency PC recovery scan
  python main.py --harden           # Hardening checks
  python main.py --version
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Cyber X Guardian — Endpoint Security Platform",
    )
    parser.add_argument("--cli", action="store_true", help="Run headless real-time protection")
    parser.add_argument("--scan", metavar="PATH", help="Scan a file or directory and exit")
    parser.add_argument(
        "--emergency-scan",
        action="store_true",
        help="Run Emergency Security Scan & PC Recovery Mode",
    )
    parser.add_argument(
        "--quarantine",
        action="store_true",
        help="With --emergency-scan: quarantine HIGH malware findings after confirmation",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Auto-confirm quarantine prompts (still skips protected system paths)",
    )
    parser.add_argument(
        "--cleanup-preview",
        action="store_true",
        help="Show Cleanup Wizard preview (temp/cache) and exit",
    )
    parser.add_argument(
        "--startup-audit",
        action="store_true",
        help="List startup persistence findings and exit",
    )
    parser.add_argument(
        "--autopilot",
        action="store_true",
        help="Fully automatic: scan + quarantine + disable startup + kill temp threats + cleanup",
    )
    parser.add_argument("--harden", action="store_true", help="Run system hardening checks")
    parser.add_argument("--version", action="store_true", help="Print version and exit")
    parser.add_argument(
        "--export-json",
        action="store_true",
        help="Export recent events to JSON and exit",
    )
    return parser.parse_args()


def _run_emergency_scan(args: argparse.Namespace) -> int:
    from recovery.emergency_scanner import emergency_scanner
    from recovery.models import Finding

    print("=== Cyber X Guardian — Emergency Security Scan ===")
    print("Safe mode: no automatic deletion of system files.")
    print("Quarantine uses backup + encrypted isolation.\n")

    def progress(msg: str, cur: int, total: int) -> None:
        print(f"[{cur}/{total}] {msg}")

    def on_finding(f: Finding) -> None:
        if f.risk in ("HIGH", "MEDIUM"):
            print(f"  ! [{f.risk}] {f.category}: {f.name} — {f.reason[:80]}")

    def confirm(f: Finding) -> bool:
        if args.yes:
            return True
        try:
            ans = input(
                f"\nQuarantine HIGH finding?\n  {f.name}\n  {f.path}\n  Reason: {f.reason}\n"
                f"Confirm quarantine (y/N): "
            ).strip().lower()
        except EOFError:
            return False
        return ans in ("y", "yes")

    result = emergency_scanner.run(
        quarantine_high=bool(args.quarantine),
        confirm_quarantine=True,
        confirm_fn=confirm if args.quarantine else None,
        check_signatures=False,
        include_browser=True,
        on_progress=progress,
        on_finding=on_finding,
    )
    result.print_summary()
    if result.ai_summary:
        print("\nAI Assistant:")
        print(result.ai_summary)
    return 0 if result.high == 0 else 2


def main() -> int:
    args = parse_args()
    import config
    from core.logger import setup_logging

    setup_logging()

    if args.version:
        print(f"{config.APP_NAME} v{config.APP_VERSION} ({config.APP_CODENAME})")
        return 0

    if args.export_json:
        from database import db

        path = db.export_events_json()
        print(f"Exported: {path}")
        return 0

    if args.autopilot:
        from recovery.autopilot import autopilot

        print("=== Cyber X Guardian — AUTO PILOT ===")
        print("Esegue tutto in automatico (path di sistema protetti).\n")

        def progress(msg: str, cur: int, total: int) -> None:
            print(f"[{cur}/{total}] {msg}")

        result = autopilot.run(on_progress=progress)
        result.print_summary()
        return 0 if (result.scan and result.scan.high == 0) or result.quarantined >= 0 else 2

    if args.emergency_scan:
        return _run_emergency_scan(args)

    if args.cleanup_preview:
        from recovery.system_cleanup import system_cleanup

        preview = system_cleanup.preview(max_age_hours=72, limit=50)
        print(f"Cleanup preview: {preview.total_files} files, {preview.total_bytes // 1024} KB")
        for item in preview.items[:30]:
            print(f"  {item.size // 1024:>6} KB | {item.age_hours:>6} h | {item.path}")
        return 0

    if args.startup_audit:
        from recovery.startup_disable import startup_manager
        from ai_assistant.analyzer import remediation_analyzer

        entries = startup_manager.list_entries(min_score=25)
        print(f"Startup entries (score>=25): {len(entries)}\n")
        for f in entries[:40]:
            print(f"[{f.risk}] {f.name} | {(f.details or {}).get('source')} | {f.path}")
            print(f"  {f.reason}")
            print()
        if entries:
            plan = remediation_analyzer.plan_from_findings(entries[:5])
            print(plan.format_text())
        return 0

    if args.harden:
        from hardening.checker import hardening_checker

        print(f"=== {config.APP_NAME} Hardening Report ===\n")
        for f in hardening_checker.run_all():
            print(f"[{f.status.upper():7}] {f.check}: {f.detail}")
        return 0

    if args.scan:
        from core.scanner import scanner

        target = Path(args.scan)
        if not target.exists():
            print(f"Path not found: {target}", file=sys.stderr)
            return 1

        def progress(path: str, i: int, total: int) -> None:
            print(f"\r[{i}/{total}] {path[:80]}", end="", flush=True)

        print(f"Scanning {target} …")
        result = scanner.scan_path(target, on_progress=progress)
        print()
        print(result.get("summary") or result)
        for t in result.get("threats") or []:
            print(f"  ! [{t.risk_level.value}] {t.title}: {t.reason}")
        return 0 if not result.get("threats") else 2

    if args.cli:
        from core.engine import engine
        import time

        print(f"{config.APP_NAME} v{config.APP_VERSION} — CLI protection mode")
        print("Press Ctrl+C to stop.\n")
        engine.start(full=True)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\nStopping…")
            engine.stop()
        return 0

    try:
        from dashboard.gui import run_gui
    except ImportError as exc:
        print(
            "PyQt6 is required for the GUI. Install dependencies:\n"
            "  pip install -r requirements.txt\n"
            f"Details: {exc}",
            file=sys.stderr,
        )
        return 1
    return run_gui()


if __name__ == "__main__":
    raise SystemExit(main())
