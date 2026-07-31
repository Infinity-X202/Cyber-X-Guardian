"""
Local quarantine sandbox.

Encrypts and isolates suspicious files, prevents execution, supports restore.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import config
from database import db
from utils.crypto_utils import decrypt_file, encrypt_file, get_or_create_key
from utils.hash_utils import sha256_file
from utils.risk import RiskLevel, SecurityEvent

logger = logging.getLogger(__name__)


class QuarantineManager:
    def __init__(self, quarantine_dir: Optional[Path] = None) -> None:
        self.dir = Path(quarantine_dir or config.QUARANTINE_DIR)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.meta_dir = self.dir / "meta"
        self.meta_dir.mkdir(parents=True, exist_ok=True)
        get_or_create_key()

    def quarantine_file(
        self,
        path: str | Path,
        reason: str = "",
        threat_type: str = "malware_generic",
        risk_level: str = "high",
        event: Optional[SecurityEvent] = None,
    ) -> Optional[dict]:
        src = Path(path)
        if not src.is_file():
            logger.warning("Cannot quarantine missing file: %s", src)
            return None

        # Never quarantine SQLite sidecars / CXG database files
        name_l = src.name.lower()
        if name_l.endswith((".db", ".db-wal", ".db-shm")) or "security.db" in name_l:
            logger.warning("Refusing to quarantine database file: %s", src)
            return None

        qid = str(uuid.uuid4())
        file_hash = sha256_file(src)
        dest = self.dir / f"{qid}.cxg"
        meta_path = self.meta_dir / f"{qid}.json"

        try:
            if config.QUARANTINE_ENCRYPT:
                encrypt_file(src, dest)
            else:
                shutil.copy2(src, dest)
                # Remove execute bits
                try:
                    dest.chmod(0o600)
                except OSError:
                    pass

            # Remove original (isolate)
            try:
                src.unlink()
            except OSError:
                # Fallback: rename if delete fails
                bak = src.with_suffix(src.suffix + ".cxg_isolated")
                try:
                    src.rename(bak)
                except OSError:
                    logger.error("Failed to isolate original file %s", src)

            record = {
                "quarantine_id": qid,
                "original_path": str(src),
                "quarantine_path": str(dest),
                "file_hash": file_hash,
                "quarantined_at": datetime.now(timezone.utc).isoformat(),
                "reason": reason or (event.reason if event else "Manual quarantine"),
                "threat_type": threat_type or (event.threat_type.value if event else "malware_generic"),
                "risk_level": risk_level or (event.risk_level.value if event else "high"),
                "restored": False,
                "metadata": {
                    "original_name": src.name,
                    "event_id": event.event_id if event else None,
                },
            }
            meta_path.write_text(json.dumps(record, indent=2), encoding="utf-8")
            db.insert_quarantine(record)
            logger.info("Quarantined %s -> %s", src, dest)
            return record
        except Exception:
            logger.exception("Quarantine failed for %s", src)
            return None

    def restore(self, quarantine_id: str, dest_path: Optional[str] = None) -> bool:
        records = {r["quarantine_id"]: r for r in db.list_quarantine(include_restored=True)}
        record = records.get(quarantine_id)
        if not record:
            # try meta file
            meta_path = self.meta_dir / f"{quarantine_id}.json"
            if meta_path.exists():
                record = json.loads(meta_path.read_text(encoding="utf-8"))
            else:
                return False

        qpath = Path(record["quarantine_path"])
        target = Path(dest_path or record["original_path"])
        if not qpath.exists():
            logger.error("Quarantine blob missing: %s", qpath)
            return False

        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            if config.QUARANTINE_ENCRYPT:
                decrypt_file(qpath, target)
            else:
                shutil.copy2(qpath, target)
            db.mark_restored(quarantine_id)
            record["restored"] = True
            meta_path = self.meta_dir / f"{quarantine_id}.json"
            if meta_path.exists():
                meta_path.write_text(json.dumps(record, indent=2), encoding="utf-8")
            qpath.unlink(missing_ok=True)
            logger.info("Restored quarantine %s to %s", quarantine_id, target)
            return True
        except Exception:
            logger.exception("Restore failed for %s", quarantine_id)
            return False

    def delete_permanent(self, quarantine_id: str) -> bool:
        records = {r["quarantine_id"]: r for r in db.list_quarantine(include_restored=True)}
        record = records.get(quarantine_id)
        meta_path = self.meta_dir / f"{quarantine_id}.json"
        if not record and meta_path.exists():
            record = json.loads(meta_path.read_text(encoding="utf-8"))
        if not record:
            return False
        try:
            Path(record["quarantine_path"]).unlink(missing_ok=True)
            meta_path.unlink(missing_ok=True)
            db.mark_restored(quarantine_id)  # treat as closed
            return True
        except OSError:
            return False

    def list_items(self) -> list[dict]:
        return db.list_quarantine(include_restored=False)


quarantine_manager = QuarantineManager()
