"""Thread-safe, corruption-tolerant SQLite persistence & lifecycle management for threat incidents."""

from __future__ import annotations

import json
import logging
import os
import shutil
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from detection.contracts import IncidentHistoryRecord

logger = logging.getLogger(__name__)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_utc_iso(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _sqlite_sidecar_bytes(db_path: Path) -> tuple[int, int, int]:
    if str(db_path) == ":memory:":
        return (0, 0, 0)
    db_b = db_path.stat().st_size if db_path.exists() else 0
    wal_p = Path(f"{db_path}-wal")
    shm_p = Path(f"{db_path}-shm")
    wal_b = wal_p.stat().st_size if wal_p.exists() else 0
    shm_b = shm_p.stat().st_size if shm_p.exists() else 0
    return (db_b, wal_b, shm_b)


class SQLiteIncidentStore:
    """Persists deduplicated ``IncidentHistoryRecord`` entries safely in SQLite.

    Lifecycle guarantees:
    - Database or corruption errors never raise uncaught exceptions into live
      capture or pipeline workers; instead errors are counted and surfaced via
      ``get_status()`` so monitoring degradation stays visible.
    - Overflowing or expired incident records are archived to append-only JSONL
      before removal from the active table when archival is configured.
    - When archival is disabled and ``allow_unarchived_prune`` is False, silent
      deletion is prevented cleanly and surfaced via ``retention_warning``.
    """

    def __init__(
        self,
        db_path: str | Path = "data/netsentinel_incidents.db",
        *,
        archive_dir: str | Path | None = None,
        retention_days: float | None = None,
        auto_archive_on_overflow: bool = True,
        allow_unarchived_prune: bool = False,
    ) -> None:
        self.db_path = Path(db_path)
        self._is_memory = str(self.db_path) == ":memory:"
        if not self._is_memory:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

        if archive_dir is not None:
            self.archive_dir: Path | None = Path(archive_dir)
        elif auto_archive_on_overflow and not self._is_memory:
            self.archive_dir = self.db_path.parent / "incident_archives"
        else:
            self.archive_dir = None

        self.retention_days: float | None = float(retention_days) if retention_days is not None else None
        self.auto_archive_on_overflow = bool(auto_archive_on_overflow)
        self.allow_unarchived_prune = bool(allow_unarchived_prune)

        self._lock = threading.Lock()
        self._persistence_errors: int = 0
        self._last_persistence_error: str | None = None
        self._archived_incidents: int = 0
        self._last_archive_path: str | None = None
        self._eviction_skipped: int = 0
        self._retention_warning: str | None = None
        self._closed: bool = False
        self._conn: sqlite3.Connection | None = None
        self._connect_and_init()

    def _connect_and_init(self) -> None:
        with self._lock:
            conn: sqlite3.Connection | None = None
            try:
                conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
                if not self._is_memory:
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
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_incident_history_last_seen
                    ON incident_history(last_seen_utc DESC)
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_incident_history_id
                    ON incident_history(incident_id)
                    """
                )
                conn.commit()
                self._conn = conn
            except (sqlite3.Error, OSError) as exc:
                if conn is not None:
                    try:
                        conn.close()
                    except sqlite3.Error:
                        pass
                self._persistence_errors += 1
                self._last_persistence_error = f"Incident DB init failed ({self.db_path}): {exc}"
                logger.warning("%s", self._last_persistence_error)
                self._conn = None

    def _archive_rows_locked(
        self,
        rows: list[tuple[str, str, str, str, str, int, str, int]],
        *,
        archive_dir: Path,
        reason: str,
    ) -> tuple[bool, Path | None, str | None]:
        """Write overflowing/expired rows to append-only JSONL preserving exact IDs & timestamps."""
        if not rows:
            return True, None, None
        try:
            archive_dir.mkdir(parents=True, exist_ok=True)
            day_tag = datetime.now(timezone.utc).strftime("%Y%m%d")
            archive_file = archive_dir / f"incidents_archive_{day_tag}.jsonl"
            archived_at = _utc_now_iso()
            with archive_file.open("a", encoding="utf-8") as fh:
                for inc_key, inc_id, status, first_s, last_s, occ, payload_json, seq in rows:
                    entry = {
                        "archived_at_utc": archived_at,
                        "archive_reason": reason,
                        "incident_id": inc_id,
                        "incident_key": inc_key,
                        "status": status,
                        "first_seen_utc": first_s,
                        "last_seen_utc": last_s,
                        "occurrence_count": int(occ),
                        "updated_seq": int(seq),
                        "record": json.loads(payload_json),
                    }
                    fh.write(json.dumps(entry, separators=(",", ":")) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._archived_incidents += len(rows)
            self._last_archive_path = str(archive_file)
            return True, archive_file, None
        except (OSError, ValueError) as exc:
            msg = f"Incident archive write failed ({archive_dir}): {exc}"
            self._persistence_errors += 1
            self._last_persistence_error = msg
            logger.warning("%s", msg)
            return False, None, msg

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
        """Persist or update one incident and archive overflowing rows before removal."""
        payload = record.model_dump_json()
        cap = max(1, int(max_incidents))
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
                    SELECT incident_key, incident_id, status, first_seen_utc,
                           last_seen_utc, occurrence_count, payload_json, updated_seq
                    FROM incident_history
                    ORDER BY updated_seq DESC
                    LIMIT -1 OFFSET ?
                    """,
                    (cap,),
                )
                overflow_rows = cur.fetchall()
                if overflow_rows:
                    if self.archive_dir is not None and self.auto_archive_on_overflow:
                        ok, _, _ = self._archive_rows_locked(
                            overflow_rows,
                            archive_dir=self.archive_dir,
                            reason="max_incidents_capacity_overflow",
                        )
                        if ok:
                            keys = [(r[0],) for r in overflow_rows]
                            cur.executemany(
                                "DELETE FROM incident_history WHERE incident_key = ?",
                                keys,
                            )
                            self._retention_warning = None
                        else:
                            self._eviction_skipped += len(overflow_rows)
                            self._retention_warning = (
                                f"Skipped evicting {len(overflow_rows)} overflowing incident(s) because archival failed."
                            )
                    elif self.allow_unarchived_prune:
                        keys = [(r[0],) for r in overflow_rows]
                        cur.executemany(
                            "DELETE FROM incident_history WHERE incident_key = ?",
                            keys,
                        )
                    else:
                        self._eviction_skipped += len(overflow_rows)
                        self._retention_warning = (
                            f"Active table exceeds max_incidents ({cap}) without archival enabled; "
                            "preserved overflow rows rather than deleting silently."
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

    def archive_incidents(
        self,
        *,
        older_than_days: float | None = None,
        archive_dir: str | Path | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Explicitly archive incidents older than ``older_than_days`` (opt-in via ``dry_run=False``)."""
        days = float(older_than_days) if older_than_days is not None else self.retention_days
        if days is None or days < 0.0:
            raise ValueError("older_than_days (or store retention_days) must be >= 0.0.")
        target_dir = Path(archive_dir) if archive_dir is not None else self.archive_dir
        if target_dir is None:
            raise ValueError("An explicit archive_dir is required to archive incidents safely.")
        cutoff_dt = datetime.now(timezone.utc) - timedelta(days=days)

        with self._lock:
            if self._conn is None:
                return {"ok": False, "error": "Database connection unavailable.", "matched": 0, "archived": 0}
            try:
                cur = self._conn.cursor()
                cur.execute(
                    """
                    SELECT incident_key, incident_id, status, first_seen_utc,
                           last_seen_utc, occurrence_count, payload_json, updated_seq
                    FROM incident_history
                    ORDER BY updated_seq ASC
                    """
                )
                all_rows = cur.fetchall()
            except (sqlite3.Error, OSError) as exc:
                return {"ok": False, "error": str(exc), "matched": 0, "archived": 0}

            matched_rows = []
            for row in all_rows:
                try:
                    last_dt = _parse_utc_iso(str(row[4]))
                    if last_dt < cutoff_dt:
                        matched_rows.append(row)
                except Exception:
                    continue

            if dry_run or not matched_rows:
                return {
                    "ok": True,
                    "dry_run": dry_run,
                    "cutoff_utc": cutoff_dt.isoformat(),
                    "matched": len(matched_rows),
                    "archived": 0,
                    "deleted_from_active": 0,
                    "archive_file": None,
                }

            ok, archive_file, err = self._archive_rows_locked(
                matched_rows,
                archive_dir=target_dir,
                reason=f"explicit_retention_{days}_days",
            )
            if not ok:
                return {
                    "ok": False,
                    "dry_run": False,
                    "cutoff_utc": cutoff_dt.isoformat(),
                    "matched": len(matched_rows),
                    "archived": 0,
                    "deleted_from_active": 0,
                    "error": err,
                }
            try:
                cur = self._conn.cursor()
                cur.executemany(
                    "DELETE FROM incident_history WHERE incident_key = ?",
                    [(r[0],) for r in matched_rows],
                )
                self._conn.commit()
            except (sqlite3.Error, OSError) as exc:
                try:
                    self._conn.rollback()
                except Exception:
                    pass
                return {
                    "ok": False,
                    "dry_run": False,
                    "cutoff_utc": cutoff_dt.isoformat(),
                    "matched": len(matched_rows),
                    "archived": len(matched_rows),
                    "deleted_from_active": 0,
                    "archive_file": str(archive_file),
                    "error": f"Archive succeeded but DB prune failed cleanly via rollback: {exc}",
                }

            return {
                "ok": True,
                "dry_run": False,
                "cutoff_utc": cutoff_dt.isoformat(),
                "matched": len(matched_rows),
                "archived": len(matched_rows),
                "deleted_from_active": len(matched_rows),
                "archive_file": str(archive_file),
            }

    def backup_database(self, dest_path: str | Path) -> dict[str, Any]:
        """Create a consistent online SQLite backup using ``sqlite3.Connection.backup``."""
        dst = Path(dest_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            if self._conn is None:
                return {"ok": False, "error": "Database connection unavailable.", "dest_path": str(dst)}
            try:
                dst_conn = sqlite3.connect(str(dst))
                try:
                    self._conn.backup(dst_conn)
                    dst_conn.commit()
                    chk = dst_conn.execute("PRAGMA quick_check").fetchone()
                    cnt = dst_conn.execute("SELECT COUNT(*) FROM incident_history").fetchone()
                finally:
                    dst_conn.close()
                return {
                    "ok": bool(chk and str(chk[0]).lower() == "ok"),
                    "dest_path": str(dst),
                    "bytes": dst.stat().st_size if dst.exists() else 0,
                    "quick_check": chk[0] if chk else None,
                    "backed_up_incidents": int(cnt[0]) if cnt else 0,
                }
            except (sqlite3.Error, OSError) as exc:
                return {"ok": False, "error": str(exc), "dest_path": str(dst)}

    @staticmethod
    def restore_database(
        backup_path: str | Path,
        dest_path: str | Path,
        *,
        safety_backup: bool = True,
    ) -> dict[str, Any]:
        """Verify backup SQLite integrity before safely restoring it into ``dest_path``."""
        src = Path(backup_path)
        dst = Path(dest_path)
        if not src.exists():
            return {"ok": False, "error": f"Backup file not found: {src}"}
        try:
            src_conn = sqlite3.connect(f"file:{src.resolve().as_posix()}?mode=ro", uri=True)
            try:
                chk = src_conn.execute("PRAGMA quick_check").fetchone()
                tables = {r[0] for r in src_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if not chk or str(chk[0]).lower() != "ok":
                    return {"ok": False, "error": f"Backup integrity failed: {chk}"}
                if "incident_history" not in tables:
                    return {"ok": False, "error": "Backup does not contain required 'incident_history' table."}
                cnt = int(src_conn.execute("SELECT COUNT(*) FROM incident_history").fetchone()[0])
            finally:
                src_conn.close()
        except (sqlite3.Error, OSError) as exc:
            return {"ok": False, "error": f"Backup verification error: {exc}"}

        pre_bak: Path | None = None
        dst.parent.mkdir(parents=True, exist_ok=True)
        if safety_backup and dst.exists():
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            pre_bak = dst.with_name(f"{dst.stem}.pre_restore_{stamp}{dst.suffix}")
            shutil.copy2(dst, pre_bak)

        stage = dst.with_name(f"{dst.stem}.restoring_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}{dst.suffix}")
        try:
            src_conn = sqlite3.connect(str(src))
            stage_conn = sqlite3.connect(str(stage))
            try:
                src_conn.backup(stage_conn)
                stage_conn.commit()
                chk2 = stage_conn.execute("PRAGMA quick_check").fetchone()
                if not chk2 or str(chk2[0]).lower() != "ok":
                    raise sqlite3.DatabaseError(f"Restored staging verification failed: {chk2}")
            finally:
                stage_conn.close()
                src_conn.close()
            for ext in ("-wal", "-shm"):
                side = Path(f"{dst}{ext}")
                if side.exists():
                    side.unlink()
            os.replace(stage, dst)
        except (sqlite3.Error, OSError) as exc:
            try:
                stage.unlink(missing_ok=True)
            except Exception:
                pass
            return {"ok": False, "error": f"Restore copy failed: {exc}", "pre_restore_backup": str(pre_bak) if pre_bak else None}

        return {
            "ok": True,
            "restored_from": str(src),
            "dest_path": str(dst),
            "restored_incidents": cnt,
            "pre_restore_backup": str(pre_bak) if pre_bak else None,
        }

    def verify_integrity(self) -> dict[str, Any]:
        """Run non-destructive SQLite ``PRAGMA quick_check`` and list active indexes."""
        with self._lock:
            if self._conn is None:
                return {"ok": False, "quick_check": None, "error": self._last_persistence_error or "Not connected."}
            try:
                chk = self._conn.execute("PRAGMA quick_check").fetchone()
                idxs = [
                    str(r[0])
                    for r in self._conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='incident_history'"
                    ).fetchall()
                ]
                return {
                    "ok": bool(chk and str(chk[0]).lower() == "ok"),
                    "quick_check": str(chk[0]) if chk else None,
                    "indexes": sorted(idxs),
                }
            except (sqlite3.Error, OSError) as exc:
                return {"ok": False, "quick_check": None, "error": str(exc)}

    def get_db_metrics(self) -> dict[str, Any]:
        """Measure SQLite sizes, row count, index coverage, archive count, and sample query latency."""
        db_b, wal_b, shm_b = _sqlite_sidecar_bytes(self.db_path)
        archive_files = 0
        archive_bytes = 0
        if self.archive_dir is not None and self.archive_dir.exists():
            for fp in self.archive_dir.glob("incidents_archive_*.jsonl"):
                archive_files += 1
                archive_bytes += fp.stat().st_size

        with self._lock:
            if self._conn is None:
                return {
                    "enabled": True,
                    "db_path": str(self.db_path),
                    "db_bytes": db_b,
                    "wal_bytes": wal_b,
                    "shm_bytes": shm_b,
                    "stored_incidents": 0,
                    "archive_files": archive_files,
                    "archive_bytes": archive_bytes,
                    "error": self._last_persistence_error or "Disconnected",
                }
            try:
                t0 = time.perf_counter()
                row = self._conn.execute(
                    "SELECT COUNT(*), MIN(first_seen_utc), MAX(last_seen_utc) FROM incident_history"
                ).fetchone()
                query_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                idxs = sorted(
                    str(r[0])
                    for r in self._conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='incident_history'"
                    ).fetchall()
                )
                return {
                    "enabled": True,
                    "db_path": str(self.db_path),
                    "db_bytes": db_b,
                    "wal_bytes": wal_b,
                    "shm_bytes": shm_b,
                    "total_sqlite_bytes": db_b + wal_b + shm_b,
                    "stored_incidents": int(row[0]) if row else 0,
                    "oldest_first_seen_utc": row[1] if row else None,
                    "newest_last_seen_utc": row[2] if row else None,
                    "indexes": idxs,
                    "query_latency_ms": query_ms,
                    "archived_incidents_session": self._archived_incidents,
                    "archive_dir": str(self.archive_dir) if self.archive_dir else None,
                    "archive_files": archive_files,
                    "archive_bytes": archive_bytes,
                    "eviction_skipped": self._eviction_skipped,
                    "retention_warning": self._retention_warning,
                }
            except (sqlite3.Error, OSError) as exc:
                return {
                    "enabled": True,
                    "db_path": str(self.db_path),
                    "db_bytes": db_b,
                    "wal_bytes": wal_b,
                    "shm_bytes": shm_b,
                    "error": str(exc),
                }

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
        """Return non-raising SQLite persistence health, size, and retention status."""
        db_b, wal_b, _ = _sqlite_sidecar_bytes(self.db_path)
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
                "archive_dir": str(self.archive_dir) if self.archive_dir else None,
                "stored_incidents": stored,
                "archived_incidents": self._archived_incidents,
                "last_archive_path": self._last_archive_path,
                "eviction_skipped": self._eviction_skipped,
                "retention_warning": self._retention_warning,
                "db_bytes": db_b,
                "wal_bytes": wal_b,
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
