"""Repair / recreate security.db schema."""
from __future__ import annotations

import sqlite3
from pathlib import Path

import config
from database import Database

p = Path(config.DATABASE_PATH)
print("db path:", p)

for suffix in ("", "-wal", "-shm"):
    f = Path(str(p) + suffix) if suffix else p
    if f.exists():
        try:
            f.unlink()
            print("removed", f.name)
        except OSError as exc:
            print("could not remove", f, exc)

db = Database()
with sqlite3.connect(str(p)) as conn:
    tables = [r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    ).fetchall()]
    print("tables:", tables)
    print("events count:", conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])

print("repair OK")
