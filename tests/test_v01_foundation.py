"""
Unit tests for Cyber X Guardian V0.1 foundation.
Run:  python -m pytest tests/ -v
  or: python -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config
from core.event_manager import EventType, RiskLevel, SecurityEvent, event_manager
from core.risk_score import score_file, score_process, score_to_level
from database import Database


class TestSecurityEvent(unittest.TestCase):
    def test_minimal_api(self) -> None:
        ev = SecurityEvent(
            type="PROCESS",
            risk="HIGH",
            description="Suspicious executable",
        )
        self.assertEqual(ev.event_type, EventType.PROCESS)
        self.assertEqual(ev.risk_level, RiskLevel.HIGH)
        self.assertIn("Suspicious", ev.description)
        data = ev.to_dict()
        self.assertEqual(data["type"], "PROCESS")
        self.assertEqual(data["risk"], "high")

    def test_roundtrip(self) -> None:
        ev = SecurityEvent(
            type="PROCESS",
            risk="medium",
            description="Temp folder binary",
            process_name="demo.exe",
            process_path=r"C:\Temp\demo.exe",
            risk_score=50,
        )
        restored = SecurityEvent.from_dict(ev.to_dict())
        self.assertEqual(restored.process_name, "demo.exe")
        self.assertEqual(restored.risk_level, RiskLevel.MEDIUM)


class TestRiskScore(unittest.TestCase):
    def test_bands(self) -> None:
        self.assertEqual(score_to_level(0), RiskLevel.INFO)
        self.assertEqual(score_to_level(20), RiskLevel.LOW)
        self.assertEqual(score_to_level(50), RiskLevel.MEDIUM)
        self.assertEqual(score_to_level(80), RiskLevel.HIGH)

    def test_unsigned_temp(self) -> None:
        assessment = score_process(
            name="payload.exe",
            path=str(Path(config.SUSPICIOUS_PATHS[0] or "/tmp") / "payload.exe"),
            signature=None,
            cpu_percent=0,
            ram_percent=0,
        )
        # unsigned +30, temp +20 = at least 50
        self.assertGreaterEqual(assessment.score, 50)
        self.assertIn(assessment.level, (RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL))
        self.assertTrue(any("Unsigned" in f or "Temp" in f for f in assessment.factors))

    def test_trusted_low(self) -> None:
        if not config.TRUSTED_PATH_PREFIXES:
            self.skipTest("No trusted prefixes")
        trusted = config.TRUSTED_PATH_PREFIXES[0]
        assessment = score_process(
            name="svchost.exe",
            path=str(Path(trusted) / "System32" / "svchost.exe"),
            signature="Signed: CN=Microsoft Windows",
            cpu_percent=1,
            ram_percent=1,
        )
        self.assertLessEqual(assessment.score, 30)

    def test_file_score(self) -> None:
        a = score_file(path=r"C:\Users\Public\weird.exe", signature=None)
        self.assertGreater(a.score, 0)


class TestEventManager(unittest.TestCase):
    def test_publish_subscribe(self) -> None:
        received: list[SecurityEvent] = []

        def cb(ev: SecurityEvent) -> None:
            received.append(ev)

        event_manager.subscribe(cb)
        try:
            event_manager.emit(
                type="PROCESS",
                risk="HIGH",
                description="unit-test-event",
                module="tests",
            )
            self.assertTrue(any(e.description == "unit-test-event" for e in received))
        finally:
            event_manager.unsubscribe(cb)


class TestDatabase(unittest.TestCase):
    def test_insert_and_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "security.db"
            db = Database(db_path)
            ev = SecurityEvent(
                type="PROCESS",
                risk="HIGH",
                description="DB test event",
                process_name="test.exe",
                process_path=r"C:\Temp\test.exe",
                risk_score=70,
                module="tests",
            )
            db.insert_event(ev)
            rows = db.get_recent_events(10)
            self.assertTrue(any(r.get("description") == "DB test event" for r in rows))
            export_path = Path(tmp) / "out.json"
            db.export_events_json(export_path)
            payload = json.loads(export_path.read_text(encoding="utf-8"))
            self.assertGreaterEqual(payload["count"], 1)


class TestEngineSmoke(unittest.TestCase):
    def test_status(self) -> None:
        from core.engine import engine

        summary = engine.status_summary()
        self.assertIn("score", summary)
        self.assertIn("version", summary)
        self.assertEqual(summary["version"], config.APP_VERSION)

    def test_list_processes(self) -> None:
        from core.engine import engine

        procs = engine.list_processes()
        self.assertIsInstance(procs, list)
        self.assertGreater(len(procs), 0)
        self.assertIn("risk_score", procs[0])


if __name__ == "__main__":
    unittest.main()
