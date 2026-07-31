"""Tests for Emergency Security Scan & Recovery (V1)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from recovery.models import Finding, is_protected_path
from recovery.recovery_report import RecoveryReport
from recovery.startup_audit import StartupAuditor
from recovery.process_audit import ProcessAuditor


class TestRecoveryModels(unittest.TestCase):
    def test_finding_format(self) -> None:
        f = Finding(
            category="malware",
            name="example.exe",
            path=r"C:\Users\User\AppData\Temp\example.exe",
            reason="Unsigned executable",
            risk="HIGH",
            risk_score=80,
            recommended_action="Quarantine",
        )
        text = f.format_text()
        self.assertIn("example.exe", text)
        self.assertIn("HIGH", text)
        self.assertIn("Quarantine", text)

    def test_protected_paths(self) -> None:
        import config

        if config.IS_WINDOWS:
            self.assertTrue(is_protected_path(r"C:\Windows\System32\notepad.exe"))
            self.assertFalse(is_protected_path(r"C:\Users\Public\Downloads\payload.exe"))


class TestAuditors(unittest.TestCase):
    def test_process_audit_runs(self) -> None:
        findings = ProcessAuditor().audit(check_signatures=False, min_score=90)
        self.assertIsInstance(findings, list)

    def test_startup_audit_runs(self) -> None:
        findings = StartupAuditor().audit()
        self.assertIsInstance(findings, list)


class TestRecoveryReport(unittest.TestCase):
    def test_json_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reporter = RecoveryReport(Path(tmp))
            findings = [
                Finding(name="a.exe", path=r"C:\Temp\a.exe", reason="temp", risk="HIGH", risk_score=80),
                Finding(name="b.exe", path=r"C:\Temp\b.exe", reason="med", risk="MEDIUM", risk_score=40),
            ]
            path = reporter.write_json(findings, filename="security_report.json")
            self.assertTrue(path.exists())
            payload = path.read_text(encoding="utf-8")
            self.assertIn("threats_found", payload)
            self.assertIn("high_risk", payload)


class TestEmergencyScannerSmoke(unittest.TestCase):
    def test_run_minimal(self) -> None:
        from recovery.emergency_scanner import EmergencyScanner

        scanner = EmergencyScanner()
        # Fast path: only process + health (skip heavy filesystem malware walk in CI)
        result_findings = []
        result_findings.extend(scanner.processes.audit(check_signatures=False, min_score=95))
        result_findings.extend(scanner.cleanup.health_findings())
        reporter = RecoveryReport()
        with tempfile.TemporaryDirectory() as tmp:
            reporter.report_dir = Path(tmp)
            path = reporter.write_json(result_findings)
            self.assertTrue(path.exists())
        self.assertIsInstance(result_findings, list)


if __name__ == "__main__":
    unittest.main()
