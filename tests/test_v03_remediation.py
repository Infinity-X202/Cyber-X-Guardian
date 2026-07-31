"""Tests for Cyber X Guardian V0.3 guided remediation features."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ai_assistant.analyzer import remediation_analyzer
from core.event_manager import SecurityEvent
from recovery.models import Finding
from recovery.system_cleanup import SystemCleanup
from recovery.startup_disable import StartupManager


class TestRemediationAnalyzer(unittest.TestCase):
    def test_plan_from_finding_startup(self) -> None:
        f = Finding(
            category="startup",
            name="unknown updater",
            path=r"C:\Users\User\AppData\Roaming\evil\update.exe",
            reason="Location: AppData",
            risk="HIGH",
            risk_score=80,
            details={"source": "registry", "location": "HKCU Run"},
        )
        plan = remediation_analyzer.plan_from_finding(f)
        self.assertIn("sospetto", plan.explanation.lower())
        types = {s.action_type for s in plan.steps}
        self.assertIn("disable_startup", types)
        self.assertTrue(plan.format_text())

    def test_plan_from_event(self) -> None:
        ev = SecurityEvent(
            type="PROCESS",
            risk="HIGH",
            description="Temp unsigned binary",
            process_name="payload.exe",
            process_path=r"C:\Users\User\AppData\Local\Temp\payload.exe",
            process_pid=1234,
        )
        plan = remediation_analyzer.plan_from_event(ev)
        self.assertTrue(plan.steps)
        self.assertEqual(plan.risk, "HIGH")


class TestCleanupPreview(unittest.TestCase):
    def test_preview_and_confirm_lock(self) -> None:
        cleaner = SystemCleanup()
        preview = cleaner.preview(max_age_hours=1, limit=20)
        self.assertIsInstance(preview.total_files, int)
        locked = cleaner.apply(confirm=False)
        self.assertEqual(locked.deleted_files, 0)
        self.assertTrue(locked.errors)


class TestStartupManager(unittest.TestCase):
    def test_list_and_confirm_lock(self) -> None:
        mgr = StartupManager()
        entries = mgr.list_entries(min_score=0)
        self.assertIsInstance(entries, list)
        if not entries:
            return
        result = mgr.disable(entries[0], confirm=False)
        self.assertFalse(result.success)


class TestVersion(unittest.TestCase):
    def test_version(self) -> None:
        import config

        self.assertTrue(config.APP_VERSION.startswith("0.3"))


if __name__ == "__main__":
    unittest.main()
