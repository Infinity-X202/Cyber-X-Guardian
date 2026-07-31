"""
SQLite persistence — Cyber X Guardian V0.1.

Primary table **EVENTS** (spec)::

    id, timestamp, type, process, path, risk, action

Extended columns keep full EDR context. Also exports JSON reports.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator, Iterable, Optional

import config
from core.event_manager import SecurityEvent


class Database:
    """Thread-safe SQLite wrapper backed by ``database/security.db``."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path or config.DATABASE_PATH)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        if not self._db_healthy():
            self._rebuild_db()
        self._init_schema()

    def _db_healthy(self) -> bool:
        if not self.db_path.exists():
            return True
        try:
            conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            try:
                row = conn.execute("PRAGMA integrity_check").fetchone()
                return bool(row and row[0] == "ok")
            finally:
                conn.close()
        except sqlite3.Error:
            return False

    def _rebuild_db(self) -> None:
        """Remove corrupted DB / WAL and start fresh."""
        for suffix in ("", "-wal", "-shm"):
            f = Path(str(self.db_path) + suffix) if suffix else self.db_path
            try:
                if f.exists():
                    f.unlink()
            except OSError:
                # Last resort: rename aside
                try:
                    f.rename(f.with_suffix(f.suffix + ".corrupt"))
                except OSError:
                    pass

    @contextmanager
    def _connect(self) -> Generator[sqlite3.Connection, None, None]:
        with self._lock:
            try:
                conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
                conn.row_factory = sqlite3.Row
                # DELETE mode is more robust than WAL under forced process kills
                conn.execute("PRAGMA journal_mode=DELETE")
                conn.execute("PRAGMA foreign_keys=ON")
            except sqlite3.DatabaseError:
                try:
                    conn.close()
                except Exception:
                    pass
                self._rebuild_db()
                conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA journal_mode=DELETE")
                conn.execute("PRAGMA foreign_keys=ON")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    type TEXT NOT NULL,
                    process TEXT,
                    path TEXT,
                    risk TEXT NOT NULL,
                    action TEXT,
                    risk_score INTEGER DEFAULT 0,
                    description TEXT,
                    threat_type TEXT,
                    process_pid INTEGER,
                    file_hash TEXT,
                    digital_signature TEXT,
                    remote_ip TEXT,
                    remote_port INTEGER,
                    module TEXT,
                    score_breakdown TEXT,
                    metadata TEXT
                );

                -- Legacy alias view-compatible table (kept for older modules)
                CREATE TABLE IF NOT EXISTS security_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    threat_type TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    title TEXT,
                    reason TEXT,
                    process_name TEXT,
                    process_pid INTEGER,
                    process_path TEXT,
                    file_path TEXT,
                    file_hash TEXT,
                    digital_signature TEXT,
                    remote_ip TEXT,
                    remote_port INTEGER,
                    action_taken TEXT,
                    module TEXT,
                    metadata TEXT
                );

                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    scan_type TEXT,
                    files_scanned INTEGER DEFAULT 0,
                    threats_found INTEGER DEFAULT 0,
                    status TEXT DEFAULT 'running',
                    summary TEXT
                );

                CREATE TABLE IF NOT EXISTS quarantine (
                    quarantine_id TEXT PRIMARY KEY,
                    original_path TEXT NOT NULL,
                    quarantine_path TEXT NOT NULL,
                    file_hash TEXT,
                    quarantined_at TEXT NOT NULL,
                    reason TEXT,
                    threat_type TEXT,
                    risk_level TEXT,
                    restored INTEGER DEFAULT 0,
                    metadata TEXT
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    title TEXT,
                    severity TEXT,
                    status TEXT DEFAULT 'open',
                    event_ids TEXT,
                    report_path TEXT,
                    notes TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);
                CREATE INDEX IF NOT EXISTS idx_events_risk ON events(risk);
                CREATE INDEX IF NOT EXISTS idx_events_type ON events(type);
                CREATE INDEX IF NOT EXISTS idx_quarantine_hash ON quarantine(file_hash);
                """
            )

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------
    def insert_event(self, event: SecurityEvent) -> None:
        data = event.to_dict()
        path = data.get("process_path") or data.get("file_path") or data.get("path")
        params_events = (
            data["event_id"],
            data["timestamp"],
            data.get("type") or data.get("event_type"),
            data.get("process_name") or data.get("process"),
            path,
            data.get("risk_level") or data.get("risk"),
            data.get("action_taken") or data.get("action"),
            data.get("risk_score", 0),
            data.get("description") or data.get("reason") or data.get("title"),
            data.get("threat_type"),
            data.get("process_pid"),
            data.get("file_hash"),
            data.get("digital_signature"),
            data.get("remote_ip"),
            data.get("remote_port"),
            data.get("module"),
            json.dumps(data.get("score_breakdown") or []),
            json.dumps(data.get("metadata") or {}),
        )
        params_legacy = (
            data["event_id"],
            data["timestamp"],
            data.get("threat_type") or "behavioral",
            data.get("risk_level") or data.get("risk") or "info",
            data.get("title"),
            data.get("reason") or data.get("description"),
            data.get("process_name"),
            data.get("process_pid"),
            data.get("process_path"),
            data.get("file_path"),
            data.get("file_hash"),
            data.get("digital_signature"),
            data.get("remote_ip"),
            data.get("remote_port"),
            data.get("action_taken"),
            data.get("module"),
            json.dumps(data.get("metadata") or {}),
        )
        try:
            self._insert_event_rows(params_events, params_legacy)
        except sqlite3.OperationalError:
            # Schema missing / DB corrupted — rebuild and retry once
            self._init_schema()
            self._insert_event_rows(params_events, params_legacy)

    def _insert_event_rows(self, params_events: tuple, params_legacy: tuple) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO events (
                    id, timestamp, type, process, path, risk, action,
                    risk_score, description, threat_type, process_pid,
                    file_hash, digital_signature, remote_ip, remote_port,
                    module, score_breakdown, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                params_events,
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO security_events (
                    event_id, timestamp, threat_type, risk_level, title, reason,
                    process_name, process_pid, process_path, file_path, file_hash,
                    digital_signature, remote_ip, remote_port, action_taken,
                    module, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                params_legacy,
            )

    def get_recent_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM events ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._event_row(r) for r in rows]

    def count_events_by_risk(self) -> dict[str, int]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT risk, COUNT(*) AS c FROM events GROUP BY risk"
            ).fetchall()
        return {r["risk"]: r["c"] for r in rows}

    def count_threats(self) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM events WHERE risk IN ('high', 'critical')"
            ).fetchone()
        return int(row["c"] if row else 0)

    def export_events_json(self, path: Optional[Path] = None, limit: int = 1000) -> Path:
        """Export recent events to a JSON report file."""
        events = self.get_recent_events(limit)
        out = Path(path) if path else (
            config.REPORT_DIR / f"events_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
        )
        out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "product": config.APP_NAME,
            "version": config.APP_VERSION,
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "count": len(events),
            "events": events,
        }
        out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        return out

    # ------------------------------------------------------------------
    # Scans / quarantine / incidents (unchanged API)
    # ------------------------------------------------------------------
    def create_scan(self, scan_id: str, scan_type: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO scans (scan_id, started_at, scan_type, status) VALUES (?, ?, ?, 'running')",
                (scan_id, datetime.now(timezone.utc).isoformat(), scan_type),
            )

    def finish_scan(
        self,
        scan_id: str,
        files_scanned: int,
        threats_found: int,
        summary: str = "",
        status: str = "completed",
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE scans SET finished_at=?, files_scanned=?, threats_found=?,
                       status=?, summary=? WHERE scan_id=?
                """,
                (
                    datetime.now(timezone.utc).isoformat(),
                    files_scanned,
                    threats_found,
                    status,
                    summary,
                    scan_id,
                ),
            )

    def get_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def insert_quarantine(self, record: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO quarantine (
                    quarantine_id, original_path, quarantine_path, file_hash,
                    quarantined_at, reason, threat_type, risk_level, restored, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["quarantine_id"],
                    record["original_path"],
                    record["quarantine_path"],
                    record.get("file_hash"),
                    record["quarantined_at"],
                    record.get("reason"),
                    record.get("threat_type"),
                    record.get("risk_level"),
                    int(record.get("restored", False)),
                    json.dumps(record.get("metadata") or {}),
                ),
            )

    def list_quarantine(self, include_restored: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM quarantine"
        if not include_restored:
            query += " WHERE restored=0"
        query += " ORDER BY quarantined_at DESC"
        with self._connect() as conn:
            rows = conn.execute(query).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            if d.get("metadata"):
                try:
                    d["metadata"] = json.loads(d["metadata"])
                except json.JSONDecodeError:
                    pass
            result.append(d)
        return result

    def mark_restored(self, quarantine_id: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE quarantine SET restored=1 WHERE quarantine_id=?",
                (quarantine_id,),
            )

    def create_incident(
        self,
        incident_id: str,
        title: str,
        severity: str,
        event_ids: Iterable[str],
        report_path: str = "",
        notes: str = "",
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, created_at, title, severity, status, event_ids, report_path, notes
                ) VALUES (?, ?, ?, ?, 'open', ?, ?, ?)
                """,
                (
                    incident_id,
                    datetime.now(timezone.utc).isoformat(),
                    title,
                    severity,
                    json.dumps(list(event_ids)),
                    report_path,
                    notes,
                ),
            )

    def get_incidents(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        result = []
        for r in rows:
            d = dict(r)
            if d.get("event_ids"):
                try:
                    d["event_ids"] = json.loads(d["event_ids"])
                except json.JSONDecodeError:
                    pass
            result.append(d)
        return result

    @staticmethod
    def _event_row(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        # Compatibility aliases for dashboard / older code
        d["event_id"] = d.get("id")
        d["risk_level"] = d.get("risk")
        d["threat_type"] = d.get("threat_type") or "behavioral"
        d["title"] = (d.get("description") or "")[:80]
        d["reason"] = d.get("description")
        d["process_name"] = d.get("process")
        d["process_path"] = d.get("path")
        d["file_path"] = d.get("path")
        d["action_taken"] = d.get("action")
        if d.get("metadata"):
            try:
                d["metadata"] = json.loads(d["metadata"])
            except (json.JSONDecodeError, TypeError):
                d["metadata"] = {}
        if d.get("score_breakdown"):
            try:
                d["score_breakdown"] = json.loads(d["score_breakdown"])
            except (json.JSONDecodeError, TypeError):
                pass
        return d


db = Database()
