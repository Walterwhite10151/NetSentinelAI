"""Thread-safe, corruption-tolerant SQLite persistence for deduplicated threat incidents."""

from __future__ import annotations

import logging
import sqlite3
import threading
from pathlib import Path
from typing import Any

from detection.contracts import IncidentHistoryRecord

logger = logging.getLogger(__name__)


class SQLiteIncidentStore:
    """Persists deduplicated ``IncidentHistoryRecord`` entries safely in SQLite.

    Database or corruption errors never raise uncaught exceptions into live
    capture or pipeline workers; instead errors are counted and surfaced via
    ``get_status()`` so monitoring degradation stays visible.
    """

    def __init__(self, db_path: str | Path = "data/netsentinel_incidents.db") -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._persistence_errors: int = 0
        self._last_persistence_error: str | None = None
        self._closed: bool = False
        self._conn: sqlite3.Connection | None = None
        self._connect_and_init()

    def _connect_and_init(self) -> None:
        with self._lock:
            try:
                conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
                if str(self.db_path) != ":memory:":
                    conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA busy_timeout=5000;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS incident_history (
                        incident_key TEXT PRIMARY KEY,
                        incident_id TEXT NOT NULL,
                        status TEXT NOT NULL,
                        first_seen_utc TEXT NOT NULL,
                        last_seen_utc TEXT NOT NULL,
                        occurrence_count INTEGER NOT NULL,
                        payload_json TEXT NOT NULL,
                        updated_seq INTEGER NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_incident_history_seq
                    ON incident_history(updated_seq DESC)
                    """
                )
                conn.commit()
                self._conn = conn
            except (sqlite3.Error, OSError) as exc:
                self._persistence_errors += 1
                self._last_persistence_error = f"Incident DB init failed ({self.db_path}): {exc}"
                logger.warning("%s", self._last_persistence_error)
                self._conn = None

    def load_recent(self, limit: int = 1000) -> list[IncidentHistoryRecord]:
        """Load persisted incidents ordered oldest-to-newest so LRU eviction order is preserved."""
        if limit < 1:
            return []
        with self._lock:
            if self._conn is None:
                return []
            try:
                cur = self._conn.cursor()
                cur.execute(
                    """
                    SELECT incident_key, payload_json
                    FROM incident_history
                    ORDER BY updated_seq DESC
                    LIMIT ?
                    """,
                    (int(limit),),
                )
                rows = cur.fetchall()
            except (sqlite3.Error, OSError) as exc:
                self._persistence_errors += 1
                self._last_persistence_error = f"Incident DB read failed: {exc}"
                logger.warning("%s", self._last_persistence_error)
                return []

        records: list[IncidentHistoryRecord] = []
        for inc_key, payload_json in reversed(rows):
            try:
                records.append(IncidentHistoryRecord.model_validate_json(payload_json))
            except Exception as exc:
                with self._lock:
                    self._persistence_errors += 1
                    self._last_persistence_error = f"Corrupted incident payload for {inc_key!r}: {exc}"
                logger.warning("Skipping corrupted persisted incident %r: %s", inc_key, exc)
        return records

    def upsert_incident(
        self,
        record: IncidentHistoryRecord,
        *,
        seq: int,
        max_incidents: int = 1000,
    ) -> bool:
        """Persist or update one incident and bound table size cleanly without throwing on DB faults."""
        payload = record.model_dump_json()
        with self._lock:
            if self._conn is None:
                return False
            try:
                cur = self._conn.cursor()
                cur.execute(
                    """
                    INSERT INTO incident_history (
                        incident_key, incident_id, status, first_seen_utc,
                        last_seen_utc, occurrence_count, payload_json, updated_seq
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(incident_key) DO UPDATE SET
                        incident_id = excluded.incident_id,
                        status = excluded.status,
                        first_seen_utc = excluded.first_seen_utc,
                        last_seen_utc = excluded.last_seen_utc,
                        occurrence_count = excluded.occurrence_count,
                        payload_json = excluded.payload_json,
                        updated_seq = excluded.updated_seq
                    """,
                    (
                        record.incident_key,
                        record.incident_id,
                        record.status,
                        record.first_seen_utc.isoformat(),
                        record.last_seen_utc.isoformat(),
                        int(record.occurrence_count),
                        payload,
                        int(seq),
                    ),
                )
                cur.execute(
                    """
                    DELETE FROM incident_history
                    WHERE incident_key NOT IN (
                        SELECT incident_key FROM incident_history
                        ORDER BY updated_seq DESC
                        LIMIT ?
                    )
                    """,
                    (max(1, int(max_incidents)),),
                )
                self._conn.commit()
                return True
            except (sqlite3.Error, OSError) as exc:
                self._persistence_errors += 1
                self._last_persistence_error = f"Incident DB write failed: {exc}"
                logger.warning("%s", self._last_persistence_error)
                try:
                    self._conn.rollback()
                except Exception:
                    pass
                return False

    def max_seq(self) -> int:
        """Return highest persisted updated_seq so restarts continue monotonically."""
        with self._lock:
            if self._conn is None:
                return 0
            try:
                row = self._conn.execute("SELECT COALESCE(MAX(updated_seq), 0) FROM incident_history").fetchone()
                return int(row[0]) if row else 0
            except (sqlite3.Error, OSError):
                return 0

    def get_status(self) -> dict[str, Any]:
        """Return non-raising SQLite persistence health and stored incident count."""
        with self._lock:
            stored = 0
            if self._conn is not None and not self._closed:
                try:
                    row = self._conn.execute("SELECT COUNT(*) FROM incident_history").fetchone()
                    stored = int(row[0]) if row else 0
                except (sqlite3.Error, OSError) as exc:
                    self._persistence_errors += 1
                    self._last_persistence_error = f"Incident DB count failed: {exc}"
            return {
                "enabled": True,
                "db_path": str(self.db_path),
                "stored_incidents": stored,
                "persistence_errors": self._persistence_errors,
                "last_persistence_error": self._last_persistence_error,
                "persistence_degraded": self._persistence_errors > 0 or (self._conn is None and not self._closed),
                "closed": self._closed,
            }

    def close(self) -> None:
        with self._lock:
            self._closed = True
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None
