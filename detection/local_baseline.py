"""SQLite-backed per-device behavioural baseline tracker with warm-up, categorical novelty & anti-poisoning guards.

Design invariants:
- Cross-platform local persistence using standard Python sqlite3 and pathlib.
- Strict separation between capture interface name and physical/logical device identity
  using explicit precedence: ``device_id`` -> validated ``src_mac`` (with LAA/randomization
  flagging) -> verified non-expired DHCP IP alias -> optional ephemeral IP fallback ->
  explicitly labeled interface/unknown fallback.
- Read-only ``assess_flow()`` executes zero uncommitted SQLite writes; write transactions
  commit atomically with rollback on error.
- Robust median/MAD-trimmed warm-up initialization prevents initial outlier spikes from
  poisoning post-warm-up baselines.
- Combines continuous z-score drift with discrete categorical novelty (protocol, dst_port,
  and compact-footprint dst_ip) while keeping numeric and categorical signals distinct.
- Bounded memory & SQLite footprint via O(1) online Welford/EWMA accumulators, bounded
  categorical vocabularies, and eviction order protecting warmed baselines ahead of
  transient un-warmed scopes.
- Strictly local and passive-only: stores zero packet payloads, never transmits telemetry
  externally, and NEVER retrains global supervised classifiers.
"""

from __future__ import annotations

import ipaddress
import json
import math
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal, Sequence

import numpy as np

from agent.platform_adapter import is_locally_administered_mac, normalize_mac_address
from detection.contracts import BaselineAssessment, FlowMetadata
from detection.schema import CANONICAL_FEATURE_NAMES, CANONICAL_FEATURE_SPECS, Verdict


def _ensure_utc(value: Any = None, *, strict: bool = False) -> datetime:
    """Normalize timestamps (datetime, ISO string, epoch seconds, or None) to UTC-aware datetime."""
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, (int, float)) and math.isfinite(float(value)) and float(value) >= 0.0:
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    if strict:
        raise ValueError(f"Unsupported timestamp value: {value!r}")
    return datetime.now(timezone.utc)


def _is_usable_ip(ip_text: str | None) -> bool:
    if not ip_text or not ip_text.strip():
        return False
    clean = ip_text.strip()
    if clean in ("0.0.0.0", "::"):
        return False
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _feature_min_scale(idx: int) -> float:
    """Return a conservative minimum scale per feature to prevent zero-variance z-score explosions."""
    spec = CANONICAL_FEATURE_SPECS[idx]
    if spec.max_value <= 2.0:
        # Binary flags and port buckets stay stabilized numerically; discrete changes are
        # handled explicitly by categorical protocol & destination-port novelty checks.
        return 0.5
    if spec.unit == "count":
        return 1.5
    if spec.unit in ("ms", "bytes", "pkt/s"):
        return 25.0
    if spec.unit == "B/s":
        return 100.0
    return 1.0


class LocalBaselineTracker:
    """Tracks per-device network flow behaviour in SQLite and detects local drift safely."""

    def __init__(
        self,
        db_path: str | Path = "data/local_baseline.db",
        min_warmup_flows: int = 200,
        min_warmup_seconds: float = 0.0,
        drift_z_threshold: float = 3.5,
        anomaly_guard_threshold: float = 0.65,
        ood_guard_threshold: float = 4.0,
        min_drifted_features: int = 1,
        max_sample_count: int = 5000,
        max_tracked_scopes: int = 1000,
        repeated_anomaly_threshold: int = 3,
        anomaly_window_seconds: float = 900.0,
        sudden_shift_min_features: int = 3,
        sudden_shift_z_multiplier: float = 2.5,
        ephemeral_ip_fallback: bool = False,
        alias_ttl_seconds: float | None = 86_400.0 * 7.0,
        max_categories_per_kind: int = 128,
        enable_categorical_novelty: bool = True,
        stabilization_flows: int = 0,
    ) -> None:
        if min_warmup_flows < 2:
            raise ValueError("min_warmup_flows must be at least 2 for variance estimation.")
        if max_sample_count < 2:
            raise ValueError("max_sample_count must be at least 2 for variance estimation.")
        if max_tracked_scopes < 1:
            raise ValueError("max_tracked_scopes must be >= 1.")
        if repeated_anomaly_threshold < 2:
            raise ValueError("repeated_anomaly_threshold must be >= 2.")
        if anomaly_window_seconds <= 0.0:
            raise ValueError("anomaly_window_seconds must be > 0.")
        if max_categories_per_kind < 8:
            raise ValueError("max_categories_per_kind must be >= 8.")

        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self.min_warmup_flows = min_warmup_flows
        self.min_warmup_seconds = min_warmup_seconds
        self.drift_z_threshold = drift_z_threshold
        self.anomaly_guard_threshold = anomaly_guard_threshold
        self.ood_guard_threshold = ood_guard_threshold
        self.min_drifted_features = min_drifted_features
        self.max_sample_count = max_sample_count
        self.max_tracked_scopes = max_tracked_scopes
        self.repeated_anomaly_threshold = repeated_anomaly_threshold
        self.anomaly_window_seconds = anomaly_window_seconds
        self.sudden_shift_min_features = sudden_shift_min_features
        self.sudden_shift_z_multiplier = sudden_shift_z_multiplier
        self.ephemeral_ip_fallback = ephemeral_ip_fallback
        self.alias_ttl_seconds = alias_ttl_seconds
        self.max_categories_per_kind = max_categories_per_kind
        self.enable_categorical_novelty = enable_categorical_novelty
        self.stabilization_flows = max(0, int(stabilization_flows))

        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.evictions_performed: int = 0
        self.evictions_deferred: int = 0
        self.current_deferred_excess: int = 0
        self.last_capacity_pressure_note: str | None = None
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            try:
                cur = self._conn.cursor()
                if str(self.db_path) != ":memory:":
                    cur.execute("PRAGMA journal_mode=WAL;")
                cur.execute("PRAGMA busy_timeout=5000;")
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS baseline_scopes (
                        host_scope TEXT PRIMARY KEY,
                        first_seen_utc TEXT NOT NULL,
                        last_seen_utc TEXT NOT NULL,
                        observed_flows INTEGER NOT NULL,
                        warmup_required_flows INTEGER NOT NULL
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS baseline_feature_stats (
                        host_scope TEXT NOT NULL,
                        feature_idx INTEGER NOT NULL,
                        count INTEGER NOT NULL,
                        mean REAL NOT NULL,
                        m2 REAL NOT NULL,
                        min_val REAL NOT NULL,
                        max_val REAL NOT NULL,
                        PRIMARY KEY (host_scope, feature_idx)
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS device_aliases (
                        alias_key TEXT PRIMARY KEY,
                        canonical_scope TEXT NOT NULL,
                        identity_type TEXT NOT NULL,
                        updated_utc TEXT NOT NULL,
                        expires_utc TEXT,
                        ownership_status TEXT NOT NULL DEFAULT 'verified'
                    )
                    """
                )
                # Backward-compatible schema upgrade if an older DB lacks new columns
                cur.execute("PRAGMA table_info(device_aliases)")
                alias_cols = {str(r[1]) for r in cur.fetchall()}
                if "expires_utc" not in alias_cols:
                    cur.execute("ALTER TABLE device_aliases ADD COLUMN expires_utc TEXT")
                if "ownership_status" not in alias_cols:
                    cur.execute(
                        "ALTER TABLE device_aliases ADD COLUMN ownership_status TEXT NOT NULL DEFAULT 'verified'"
                    )

                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS device_anomaly_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        host_scope TEXT NOT NULL,
                        event_utc TEXT NOT NULL,
                        max_z REAL NOT NULL,
                        n_drifted INTEGER NOT NULL
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_anomaly_scope_time
                    ON device_anomaly_events (host_scope, event_utc)
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS device_categorical_stats (
                        host_scope TEXT NOT NULL,
                        category_kind TEXT NOT NULL,
                        category_value TEXT NOT NULL,
                        count INTEGER NOT NULL,
                        last_seen_utc TEXT NOT NULL,
                        PRIMARY KEY (host_scope, category_kind, category_value)
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS device_warmup_samples (
                        host_scope TEXT NOT NULL,
                        sample_idx INTEGER NOT NULL,
                        vector_json TEXT NOT NULL,
                        PRIMARY KEY (host_scope, sample_idx)
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS protected_scopes (
                        host_scope TEXT PRIMARY KEY,
                        pinned_utc TEXT NOT NULL
                    )
                    """
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def close(self) -> None:
        """Close the underlying SQLite connection safely."""
        with self._lock:
            self._conn.close()

    def verify_integrity(self) -> dict[str, Any]:
        """Run non-destructive SQLite ``PRAGMA quick_check`` on the baseline database."""
        with self._lock:
            try:
                chk = self._conn.execute("PRAGMA quick_check").fetchone()
                return {
                    "ok": bool(chk and str(chk[0]).lower() == "ok"),
                    "quick_check": str(chk[0]) if chk else None,
                    "db_path": str(self.db_path),
                }
            except (sqlite3.Error, OSError) as exc:
                return {"ok": False, "quick_check": None, "db_path": str(self.db_path), "error": str(exc)}

    def backup_database(self, dest_path: str | Path) -> dict[str, Any]:
        """Create a consistent online backup of the baseline SQLite database."""
        dst = Path(dest_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            try:
                dst_conn = sqlite3.connect(str(dst))
                try:
                    self._conn.backup(dst_conn)
                    dst_conn.commit()
                    chk = dst_conn.execute("PRAGMA quick_check").fetchone()
                finally:
                    dst_conn.close()
                return {
                    "ok": bool(chk and str(chk[0]).lower() == "ok"),
                    "dest_path": str(dst),
                    "bytes": dst.stat().st_size if dst.exists() else 0,
                    "quick_check": str(chk[0]) if chk else None,
                }
            except (sqlite3.Error, OSError) as exc:
                return {"ok": False, "dest_path": str(dst), "error": str(exc)}

    def get_db_metrics(self) -> dict[str, Any]:
        """Return SQLite file sizes and bounded baseline table row counts."""
        is_mem = str(self.db_path) == ":memory:"
        db_b = self.db_path.stat().st_size if (not is_mem and self.db_path.exists()) else 0
        wal_p = Path(f"{self.db_path}-wal")
        shm_p = Path(f"{self.db_path}-shm")
        wal_b = wal_p.stat().st_size if (not is_mem and wal_p.exists()) else 0
        shm_b = shm_p.stat().st_size if (not is_mem and shm_p.exists()) else 0
        with self._lock:
            try:
                scopes = int(self._conn.execute("SELECT COUNT(*) FROM baseline_scopes").fetchone()[0])
                ready = int(
                    self._conn.execute(
                        "SELECT COUNT(*) FROM baseline_scopes WHERE observed_flows >= ?",
                        (self.min_warmup_flows,),
                    ).fetchone()[0]
                )
                warmup = int(self._conn.execute("SELECT COUNT(*) FROM device_warmup_samples").fetchone()[0])
                anoms = int(self._conn.execute("SELECT COUNT(*) FROM device_anomaly_events").fetchone()[0])
                return {
                    "db_path": str(self.db_path),
                    "db_bytes": db_b,
                    "wal_bytes": wal_b,
                    "shm_bytes": shm_b,
                    "total_sqlite_bytes": db_b + wal_b + shm_b,
                    "tracked_scopes": scopes,
                    "ready_baselines": ready,
                    "warmup_sample_rows": warmup,
                    "anomaly_event_rows": anoms,
                    "max_tracked_scopes": self.max_tracked_scopes,
                }
            except (sqlite3.Error, OSError) as exc:
                return {"db_path": str(self.db_path), "db_bytes": db_b, "error": str(exc)}

    def _get_scope_state_locked(
        self, host_scope: str
    ) -> tuple[datetime | None, datetime | None, int, dict[int, tuple[int, float, float, float, float]]]:
        cur = self._conn.cursor()
        cur.execute(
            "SELECT first_seen_utc, last_seen_utc, observed_flows FROM baseline_scopes WHERE host_scope = ?",
            (host_scope,),
        )
        row = cur.fetchone()
        if row is None:
            return None, None, 0, {}
        first_seen = _ensure_utc(row[0])
        last_seen = _ensure_utc(row[1])
        observed_flows = int(row[2])

        cur.execute(
            """
            SELECT feature_idx, count, mean, m2, min_val, max_val
            FROM baseline_feature_stats
            WHERE host_scope = ?
            """,
            (host_scope,),
        )
        stats = {
            int(r[0]): (int(r[1]), float(r[2]), float(r[3]), float(r[4]), float(r[5]))
            for r in cur.fetchall()
        }
        return first_seen, last_seen, observed_flows, stats

    def register_device_alias(
        self,
        alias_key: str,
        canonical_scope: str,
        identity_type: str = "device_id",
        now_utc: datetime | None = None,
        *,
        ttl_seconds: float | None = None,
        allow_reassign: bool = False,
    ) -> str:
        """Bind a secondary alias (e.g. ``ip:192.168.1.50``) to a verified device scope.

        When a non-expired alias already points to a different ``canonical_scope`` and
        ``allow_reassign=False``, ownership is flagged ``'ambiguous'`` instead of silently
        merging distinct devices.
        """
        clean_alias = alias_key.strip()
        clean_scope = canonical_scope.strip()
        if not clean_alias or not clean_scope:
            raise ValueError("alias_key and canonical_scope must be non-empty strings.")
        now = _ensure_utc(now_utc)
        now_iso = now.isoformat()
        eff_ttl = self.alias_ttl_seconds if ttl_seconds is None else ttl_seconds
        exp_iso = (
            (now + timedelta(seconds=eff_ttl)).isoformat()
            if eff_ttl is not None and eff_ttl > 0.0
            else None
        )

        with self._lock:
            try:
                cur = self._conn.cursor()
                cur.execute(
                    "SELECT canonical_scope, expires_utc, ownership_status FROM device_aliases WHERE alias_key = ?",
                    (clean_alias,),
                )
                existing = cur.fetchone()
                status = "verified"
                target_scope = clean_scope
                if existing is not None:
                    prev_scope, prev_exp, _ = str(existing[0]), existing[1], str(existing[2])
                    is_expired = prev_exp is not None and _ensure_utc(prev_exp) < now
                    if prev_scope != clean_scope and not is_expired and not allow_reassign:
                        status = "ambiguous"
                        target_scope = prev_scope

                cur.execute(
                    """
                    INSERT INTO device_aliases (alias_key, canonical_scope, identity_type, updated_utc, expires_utc, ownership_status)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(alias_key) DO UPDATE SET
                        canonical_scope = excluded.canonical_scope,
                        identity_type = excluded.identity_type,
                        updated_utc = excluded.updated_utc,
                        expires_utc = excluded.expires_utc,
                        ownership_status = excluded.ownership_status
                    """,
                    (clean_alias, target_scope, identity_type, now_iso, exp_iso, status),
                )
                self._conn.commit()
                return status
            except Exception:
                self._conn.rollback()
                raise

    def rebind_device_ip(
        self,
        canonical_scope: str,
        new_src_ip: str,
        old_src_ip: str | None = None,
        src_mac: str | None = None,
        now_utc: datetime | None = None,
        *,
        ttl_seconds: float | None = None,
        allow_reassign: bool = True,
    ) -> str:
        """Atomically transfer/rebind a DHCP IP lease and optional MAC to a stable device scope."""
        clean_scope = canonical_scope.strip()
        if not clean_scope:
            raise ValueError("canonical_scope must not be empty.")
        now = _ensure_utc(now_utc)
        now_iso = now.isoformat()
        eff_ttl = self.alias_ttl_seconds if ttl_seconds is None else ttl_seconds
        exp_iso = (
            (now + timedelta(seconds=eff_ttl)).isoformat()
            if eff_ttl is not None and eff_ttl > 0.0
            else None
        )
        norm_mac = normalize_mac_address(src_mac) if src_mac else None

        with self._lock:
            try:
                cur = self._conn.cursor()
                if old_src_ip and old_src_ip.strip():
                    cur.execute(
                        "DELETE FROM device_aliases WHERE alias_key = ? AND canonical_scope = ?",
                        (f"ip:{old_src_ip.strip()}", clean_scope),
                    )
                if norm_mac is not None:
                    cur.execute(
                        """
                        INSERT INTO device_aliases (alias_key, canonical_scope, identity_type, updated_utc, expires_utc, ownership_status)
                        VALUES (?, ?, ?, ?, ?, 'verified')
                        ON CONFLICT(alias_key) DO UPDATE SET
                            canonical_scope = excluded.canonical_scope,
                            identity_type = excluded.identity_type,
                            updated_utc = excluded.updated_utc,
                            expires_utc = excluded.expires_utc,
                            ownership_status = 'verified'
                        """,
                        (f"mac:{norm_mac}", clean_scope, "mac_address", now_iso, exp_iso),
                    )
                if _is_usable_ip(new_src_ip):
                    ip_key = f"ip:{new_src_ip.strip()}"
                    cur.execute(
                        "SELECT canonical_scope, expires_utc FROM device_aliases WHERE alias_key = ?",
                        (ip_key,),
                    )
                    existing = cur.fetchone()
                    status = "verified"
                    target_scope = clean_scope
                    if existing is not None:
                        prev_scope, prev_exp = str(existing[0]), existing[1]
                        is_expired = prev_exp is not None and _ensure_utc(prev_exp) < now
                        if prev_scope != clean_scope and not is_expired and not allow_reassign:
                            status = "ambiguous"
                            target_scope = prev_scope
                    cur.execute(
                        """
                        INSERT INTO device_aliases (alias_key, canonical_scope, identity_type, updated_utc, expires_utc, ownership_status)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(alias_key) DO UPDATE SET
                            canonical_scope = excluded.canonical_scope,
                            identity_type = excluded.identity_type,
                            updated_utc = excluded.updated_utc,
                            expires_utc = excluded.expires_utc,
                            ownership_status = excluded.ownership_status
                        """,
                        (ip_key, target_scope, "dhcp_rebound_alias", now_iso, exp_iso, status),
                    )
                self._conn.commit()
                return clean_scope
            except Exception:
                self._conn.rollback()
                raise

    def expire_stale_aliases(self, now_utc: datetime | None = None) -> int:
        """Delete expired DHCP/device aliases atomically and return removed count."""
        now_iso = _ensure_utc(now_utc).isoformat()
        with self._lock:
            try:
                cur = self._conn.cursor()
                cur.execute(
                    "DELETE FROM device_aliases WHERE expires_utc IS NOT NULL AND expires_utc < ?",
                    (now_iso,),
                )
                removed = int(cur.rowcount or 0)
                self._conn.commit()
                return removed
            except Exception:
                self._conn.rollback()
                raise

    def _lookup_alias_locked(
        self, alias_key: str, now_iso: str
    ) -> tuple[str, str, str] | None:
        cur = self._conn.cursor()
        cur.execute(
            """
            SELECT canonical_scope, identity_type, ownership_status
            FROM device_aliases
            WHERE alias_key = ?
              AND (expires_utc IS NULL OR expires_utc >= ?)
            """,
            (alias_key, now_iso),
        )
        row = cur.fetchone()
        if row is None:
            return None
        return str(row[0]), str(row[1]), str(row[2])

    def resolve_scope_for_metadata(
        self,
        metadata: FlowMetadata | None = None,
        *,
        host_scope: str | None = None,
        allow_ephemeral_ip_fallback: bool | None = None,
        now_utc: datetime | None = None,
    ) -> tuple[str, str]:
        """Resolve a local baseline scope & explicit identity provenance (read-only).

        Precedence (completely decoupled from capture ``interface_name``):
        1. Explicit configured ``metadata.device_id`` (or verified alias).
        2. Normalized unicast ``metadata.src_mac`` (or verified MAC alias; LAA flagged).
        3. Non-expired verified ``ip:<src_ip>`` alias in ``device_aliases`` (ambiguous
           conflicts never merge into another device's scope).
        4. Explicit caller-provided ``host_scope`` distinct from ``interface_name``.
        5. Optional ephemeral ``ip:<src_ip>`` fallback (if enabled).
        6. Explicit interface fallback (``interface_fallback_unverified``) or ``unknown_identity``.
        """
        use_ip_fb = (
            self.ephemeral_ip_fallback
            if allow_ephemeral_ip_fallback is None
            else allow_ephemeral_ip_fallback
        )
        now_iso = _ensure_utc(now_utc or (metadata.timestamp_utc if metadata else None)).isoformat()

        raw_scope = (
            host_scope.strip()
            if host_scope and host_scope.strip()
            else (metadata.host_scope.strip() if metadata and metadata.host_scope else "")
        )
        iface_name = (
            metadata.interface_name.strip()
            if metadata and metadata.interface_name and metadata.interface_name.strip()
            else ""
        )

        if metadata is not None:
            with self._lock:
                is_explicit_unverified = metadata.identity_status in (
                    "unverified_midstream",
                    "unverified_stateless",
                    "ambiguous_simultaneous_syn",
                    "configured_unverified_endpoint",
                    "verified_syn_no_mac",
                    "verified_synack_no_mac",
                    "verified_udp_client_no_mac",
                )
                if not is_explicit_unverified and metadata.device_id and metadata.device_id.strip():
                    dev_key = f"device:{metadata.device_id.strip()}"
                    aliased = self._lookup_alias_locked(dev_key, now_iso)
                    if aliased is not None and aliased[2] == "verified":
                        return aliased[0], aliased[1]
                    return dev_key, "configured_device_id"
                raw_mac_candidate = (
                    metadata.verified_mac
                    if metadata.verified_mac is not None
                    else (
                        metadata.src_mac
                        if metadata.identity_status in ("unspecified", "configured")
                        else None
                    )
                )
                norm_mac = (
                    normalize_mac_address(raw_mac_candidate)
                    if (raw_mac_candidate and not is_explicit_unverified)
                    else None
                )
                if norm_mac is not None:
                    mac_key = f"mac:{norm_mac}"
                    aliased = self._lookup_alias_locked(mac_key, now_iso)
                    if aliased is not None and aliased[2] == "verified":
                        return aliased[0], aliased[1]
                    prov = (
                        "mac_randomized_warning"
                        if is_locally_administered_mac(norm_mac)
                        else "mac_derived"
                    )
                    return mac_key, prov

                if not is_explicit_unverified and _is_usable_ip(metadata.src_ip):
                    ip_key = f"ip:{metadata.src_ip.strip()}"
                    aliased = self._lookup_alias_locked(ip_key, now_iso)
                    if aliased is not None:
                        canonical, _, ownership = aliased
                        if ownership == "ambiguous":
                            if (
                                raw_scope
                                and raw_scope not in ("global", "default")
                                and raw_scope != iface_name
                            ):
                                return raw_scope, "explicit_scope"
                            return f"ambiguous_ip:{metadata.src_ip.strip()}", "ambiguous_alias_conflict"
                        return canonical, "dhcp_rebound_alias"

                if is_explicit_unverified:
                    fallback_iface = iface_name or raw_scope or "default"
                    if fallback_iface in ("", "global", "default"):
                        return fallback_iface, f"{metadata.identity_status}_fallback"
                    if metadata.identity_status in ("unverified_midstream", "unverified_stateless"):
                        return fallback_iface, f"{metadata.identity_status}_fallback"
                    return fallback_iface, "interface_fallback_unverified"

        if raw_scope and raw_scope not in ("global", "default") and raw_scope != iface_name:
            return raw_scope, "explicit_scope"

        if use_ip_fb and metadata is not None and _is_usable_ip(metadata.src_ip):
            return f"ip:{metadata.src_ip.strip()}", "ip_fallback"

        if raw_scope and raw_scope == iface_name and raw_scope not in ("", "global", "default"):
            return raw_scope, "interface_fallback_unverified"
        if iface_name and iface_name not in ("", "global", "default"):
            return iface_name, "interface_fallback_unverified"
        if raw_scope in ("global", "default"):
            return raw_scope, "missing_identity_fallback"
        return "unidentified_device", "missing_identity_fallback"

    def pin_scope(self, host_scope: str, now_utc: datetime | None = None) -> None:
        """Persistently protect a scope from automatic capacity eviction."""
        clean = host_scope.strip()
        if not clean:
            raise ValueError("host_scope must not be empty.")
        now_iso = _ensure_utc(now_utc).isoformat()
        with self._lock:
            try:
                cur = self._conn.cursor()
                cur.execute("SELECT 1 FROM protected_scopes WHERE host_scope = ?", (clean,))
                already_pinned = cur.fetchone() is not None
                cur.execute(
                    """
                    INSERT INTO protected_scopes (host_scope, pinned_utc)
                    VALUES (?, ?)
                    ON CONFLICT(host_scope) DO UPDATE SET pinned_utc = excluded.pinned_utc
                    """,
                    (clean, now_iso),
                )
                if not already_pinned:
                    cur.execute("SELECT 1 FROM baseline_scopes WHERE host_scope = ?", (clean,))
                    in_baseline = cur.fetchone() is not None
                    cur.execute("SELECT COUNT(*) FROM baseline_scopes")
                    total = int(cur.fetchone()[0])
                    if total > self.max_tracked_scopes:
                        self.current_deferred_excess = max(0, total - self.max_tracked_scopes)
                        if in_baseline:
                            self.evictions_deferred += 1
                        self.last_capacity_pressure_note = (
                            f"Capacity pressure: {total}/{self.max_tracked_scopes} tracked scopes retained "
                            f"(current protected excess: {self.current_deferred_excess})."
                        )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def unpin_scope(self, host_scope: str) -> None:
        """Allow a previously pinned scope to participate in capacity eviction."""
        clean = host_scope.strip()
        with self._lock:
            try:
                cur = self._conn.cursor()
                cur.execute("DELETE FROM protected_scopes WHERE host_scope = ?", (clean,))
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def get_capacity_status(self) -> dict[str, Any]:
        """Return bounded-storage capacity, pressure, and cumulative eviction telemetry."""
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("SELECT COUNT(*) FROM baseline_scopes")
            tracked = int(cur.fetchone()[0])
            cur.execute("SELECT COUNT(*) FROM protected_scopes")
            pinned = int(cur.fetchone()[0])
        current_excess = max(0, tracked - self.max_tracked_scopes)
        return {
            "tracked_scopes": tracked,
            "max_tracked_scopes": self.max_tracked_scopes,
            "pinned_scopes": pinned,
            "capacity_pressure_active": tracked > self.max_tracked_scopes,
            "current_deferred_excess": current_excess,
            "evictions_performed": self.evictions_performed,
            "evictions_deferred": self.evictions_deferred,
            "note": self.last_capacity_pressure_note,
        }

    def _evict_if_over_capacity_locked(
        self,
        protected_scopes: set[str] | None = None,
        *,
        new_protected_count: int = 0,
    ) -> dict[str, int]:
        """Keep SQLite tracked scopes bounded without EVER evicting protected scopes.

        Only explicitly pinned/caller-protected scopes are excluded from eviction; transient
        unprotected scopes in a batch remain eligible victims so large batches cannot
        bypass ``max_tracked_scopes``.
        """
        cur = self._conn.cursor()
        cur.execute("SELECT COUNT(*) FROM baseline_scopes")
        total = int(cur.fetchone()[0])
        excess = total - self.max_tracked_scopes
        if excess <= 0:
            self.current_deferred_excess = 0
            self.last_capacity_pressure_note = None
            return {"evicted": 0, "deferred": 0}

        cur.execute("SELECT host_scope FROM protected_scopes")
        persisted_pinned = {str(r[0]) for r in cur.fetchall()}
        all_protected = sorted((protected_scopes or set()) | persisted_pinned)

        if all_protected:
            placeholders = ", ".join("?" for _ in all_protected)
            cur.execute(
                f"""
                SELECT host_scope FROM baseline_scopes
                WHERE host_scope NOT IN ({placeholders})
                ORDER BY
                    CASE WHEN observed_flows >= warmup_required_flows THEN 1 ELSE 0 END ASC,
                    observed_flows ASC,
                    last_seen_utc ASC
                LIMIT ?
                """,
                (*all_protected, excess),
            )
        else:
            cur.execute(
                """
                SELECT host_scope FROM baseline_scopes
                ORDER BY
                    CASE WHEN observed_flows >= warmup_required_flows THEN 1 ELSE 0 END ASC,
                    observed_flows ASC,
                    last_seen_utc ASC
                LIMIT ?
                """,
                (excess,),
            )

        victims = [str(r[0]) for r in cur.fetchall()]
        if victims:
            # Batch-delete in SQLite parameter chunks to keep large-batch eviction fast
            chunk_size = 200
            for start in range(0, len(victims), chunk_size):
                chunk = victims[start : start + chunk_size]
                ph = ", ".join("?" for _ in chunk)
                cur.execute(f"DELETE FROM baseline_feature_stats WHERE host_scope IN ({ph})", chunk)
                cur.execute(f"DELETE FROM device_anomaly_events WHERE host_scope IN ({ph})", chunk)
                cur.execute(f"DELETE FROM device_categorical_stats WHERE host_scope IN ({ph})", chunk)
                cur.execute(f"DELETE FROM device_warmup_samples WHERE host_scope IN ({ph})", chunk)
                cur.execute(f"DELETE FROM device_aliases WHERE canonical_scope IN ({ph})", chunk)
                cur.execute(f"DELETE FROM baseline_scopes WHERE host_scope IN ({ph})", chunk)

        self.evictions_performed += len(victims)
        remaining_total = total - len(victims)
        unresolved_excess = max(0, excess - len(victims))
        self.current_deferred_excess = unresolved_excess
        # Only increment cumulative evictions_deferred when newly admitted protected scopes
        # prevented full eviction; steady-state updates on already-pinned scopes add 0.
        deferred_now = min(unresolved_excess, max(0, int(new_protected_count)))
        if deferred_now > 0:
            self.evictions_deferred += deferred_now
        if unresolved_excess > 0:
            self.last_capacity_pressure_note = (
                f"Capacity pressure: {remaining_total}/{self.max_tracked_scopes} tracked scopes retained "
                f"(current protected excess: {unresolved_excess})."
            )
        else:
            self.last_capacity_pressure_note = None
        return {"evicted": len(victims), "deferred": deferred_now}

    def _count_recent_anomalies_readonly_locked(
        self, host_scope: str, now: datetime
    ) -> int:
        cutoff_iso = (now - timedelta(seconds=self.anomaly_window_seconds)).isoformat()
        cur = self._conn.cursor()
        cur.execute(
            "SELECT COUNT(*) FROM device_anomaly_events WHERE host_scope = ? AND event_utc >= ?",
            (host_scope, cutoff_iso),
        )
        return int(cur.fetchone()[0])

    def _assess_categorical_novelty_locked(
        self, host_scope: str, metadata: FlowMetadata
    ) -> list[str]:
        """Compare flow protocol/dst_port/dst_ip against learned per-device distributions (read-only)."""
        if not self.enable_categorical_novelty:
            return []

        cur = self._conn.cursor()
        cur.execute(
            """
            SELECT category_kind, category_value, count
            FROM device_categorical_stats
            WHERE host_scope = ?
            """,
            (host_scope,),
        )
        rows = cur.fetchall()
        if not rows:
            return []

        by_kind: dict[str, dict[str, int]] = {"protocol": {}, "dst_port": {}, "dst_ip": {}}
        for kind, val, cnt in rows:
            k_str = str(kind)
            if k_str in by_kind:
                by_kind[k_str][str(val)] = int(cnt)

        anomalies: list[str] = []
        proto_counts = by_kind["protocol"]
        total_proto = sum(proto_counts.values())
        if (
            total_proto >= self.min_warmup_flows
            and metadata.protocol in ("TCP", "UDP", "ICMP")
        ):
            p_cnt = proto_counts.get(metadata.protocol, 0)
            if p_cnt == 0 or (p_cnt / float(total_proto)) < 0.01:
                anomalies.append(f"unseen_protocol:{metadata.protocol}")

        port_counts = by_kind["dst_port"]
        total_ports = sum(port_counts.values())
        if total_ports >= self.min_warmup_flows and metadata.dst_port > 0:
            port_key = str(metadata.dst_port)
            if port_counts.get(port_key, 0) == 0:
                max_top = max(port_counts.values()) if port_counts else 0
                top_share = max_top / float(total_ports)
                if len(port_counts) <= 25 or top_share >= 0.70:
                    anomalies.append(f"unseen_dst_port:{port_key}")

        ip_counts = by_kind["dst_ip"]
        total_ips = sum(ip_counts.values())
        if total_ips >= self.min_warmup_flows and _is_usable_ip(metadata.dst_ip):
            clean_ip = metadata.dst_ip.strip()
            # Flag unseen dst_ip only for tightly focused endpoints (e.g. IoT/single servers)
            # where unique peer count is small AND a dominant peer accounts for >= 50% of traffic,
            # avoiding false loops on generic multi-peer enterprise clients.
            if ip_counts.get(clean_ip, 0) == 0 and len(ip_counts) <= 10:
                max_ip_cnt = max(ip_counts.values()) if ip_counts else 0
                top_ip_share = max_ip_cnt / float(total_ips)
                if top_ip_share >= 0.50:
                    anomalies.append(f"unseen_dst_ip:{clean_ip}")

        return anomalies

    def record_anomaly_observation(
        self,
        host_scope: str,
        max_z: float,
        n_drifted: int,
        now_utc: datetime | None = None,
    ) -> int:
        """Record an anomalous observation and prune expired events in one committed transaction."""
        now = _ensure_utc(now_utc)
        now_iso = now.isoformat()
        cutoff_iso = (now - timedelta(seconds=self.anomaly_window_seconds)).isoformat()
        with self._lock:
            try:
                cur = self._conn.cursor()
                cur.execute(
                    "DELETE FROM device_anomaly_events WHERE host_scope = ? AND event_utc < ?",
                    (host_scope, cutoff_iso),
                )
                cur.execute(
                    """
                    INSERT INTO device_anomaly_events (host_scope, event_utc, max_z, n_drifted)
                    VALUES (?, ?, ?, ?)
                    """,
                    (host_scope, now_iso, float(max_z), int(n_drifted)),
                )
                cur.execute(
                    """
                    DELETE FROM device_anomaly_events
                    WHERE host_scope = ? AND id NOT IN (
                        SELECT id FROM device_anomaly_events
                        WHERE host_scope = ?
                        ORDER BY id DESC
                        LIMIT 50
                    )
                    """,
                    (host_scope, host_scope),
                )
                cur.execute(
                    "SELECT COUNT(*) FROM device_anomaly_events WHERE host_scope = ? AND event_utc >= ?",
                    (host_scope, cutoff_iso),
                )
                cnt = int(cur.fetchone()[0])
                self._conn.commit()
                return cnt
            except Exception:
                self._conn.rollback()
                raise

    def list_scopes(self) -> list[dict[str, Any]]:
        """Return bounded metadata summaries for all persisted local baselines."""
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                SELECT host_scope, first_seen_utc, last_seen_utc, observed_flows, warmup_required_flows
                FROM baseline_scopes
                ORDER BY last_seen_utc DESC
                """
            )
            rows = cur.fetchall()
        summaries: list[dict[str, Any]] = []
        for row in rows:
            first_dt = _ensure_utc(row[1])
            last_dt = _ensure_utc(row[2])
            summaries.append(
                {
                    "host_scope": str(row[0]),
                    "first_seen_utc": first_dt.isoformat(),
                    "last_seen_utc": last_dt.isoformat(),
                    "observed_flows": int(row[3]),
                    "warmup_required_flows": int(row[4]),
                    "baseline_age_seconds": max(0.0, (last_dt - first_dt).total_seconds()),
                }
            )
        return summaries

    def get_scope_summary(self, host_scope: str) -> dict[str, Any] | None:
        """Inspect persisted baseline state, age, and sample count for a single scope."""
        with self._lock:
            first_seen, last_seen, observed_flows, stats = self._get_scope_state_locked(host_scope)
            if first_seen is None or last_seen is None:
                return None
            cur = self._conn.cursor()
            cur.execute(
                "SELECT COUNT(*) FROM device_anomaly_events WHERE host_scope = ?",
                (host_scope,),
            )
            anom_events = int(cur.fetchone()[0])
        return {
            "host_scope": host_scope,
            "first_seen_utc": first_seen.isoformat(),
            "last_seen_utc": last_seen.isoformat(),
            "observed_flows": observed_flows,
            "warmup_required_flows": self.min_warmup_flows,
            "baseline_age_seconds": max(0.0, (last_seen - first_seen).total_seconds()),
            "tracked_features": len(stats),
            "stored_anomaly_events": anom_events,
        }

    def assess_flow(
        self,
        feature_vector: np.ndarray,
        host_scope: str = "global",
        now_utc: datetime | None = None,
        *,
        identity_source: str = "explicit_scope",
        record_drift_event: bool = True,
        metadata: FlowMetadata | None = None,
    ) -> BaselineAssessment:
        """Assess whether a flow deviates from the device baseline.

        Strictly read-only when no anomaly is recorded (zero uncommitted SQLite writes).
        """
        vec = np.asarray(feature_vector, dtype=np.float64)
        if vec.shape != (len(CANONICAL_FEATURE_NAMES),):
            raise ValueError(
                f"Expected feature vector of length {len(CANONICAL_FEATURE_NAMES)}, got {vec.shape}."
            )

        now = _ensure_utc(now_utc, strict=now_utc is not None)
        with self._lock:
            first_seen, last_seen, observed_flows, stats = self._get_scope_state_locked(host_scope)
            recent_anomalies = self._count_recent_anomalies_readonly_locked(host_scope, now)
            cat_anomalies = (
                self._assess_categorical_novelty_locked(host_scope, metadata)
                if metadata is not None
                and observed_flows >= self.min_warmup_flows
                and len(stats) == len(CANONICAL_FEATURE_NAMES)
                else []
            )

        elapsed_sec = max(0.0, (now - first_seen).total_seconds()) if first_seen is not None else 0.0
        warmed_up = (
            observed_flows >= self.min_warmup_flows
            and elapsed_sec >= self.min_warmup_seconds
            and len(stats) == len(CANONICAL_FEATURE_NAMES)
        )

        if not warmed_up:
            return BaselineAssessment(
                host_scope=host_scope,
                baseline_status="WARMING_UP",
                observed_flows=observed_flows,
                warmup_required_flows=self.min_warmup_flows,
                is_anomalous_drift=False,
                max_drift_z_score=0.0,
                drifted_features=[],
                updated_baseline=False,
                baseline_age_seconds=round(elapsed_sec, 3),
                first_seen_utc=first_seen,
                last_seen_utc=last_seen,
                anomaly_pattern="warming_up",
                recent_anomaly_count=recent_anomalies,
                identity_source=identity_source,
                categorical_anomalies=[],
                note=(
                    f"Warm-up active ({observed_flows}/{self.min_warmup_flows} flows, "
                    f"{elapsed_sec:.1f}/{self.min_warmup_seconds:.1f}s)."
                ),
            )

        z_scores: list[tuple[str, float]] = []
        for idx, name in enumerate(CANONICAL_FEATURE_NAMES):
            count, mean, m2, _, _ = stats[idx]
            effective_count = min(count, self.max_sample_count)
            variance = m2 / max(effective_count - 1, 1)
            std = math.sqrt(max(variance, 0.0))
            scale = max(std, 0.05 * abs(mean), _feature_min_scale(idx))
            z = abs(float(vec[idx]) - mean) / scale
            if z >= self.drift_z_threshold:
                z_scores.append((name, z))

        max_z = max((z for _, z in z_scores), default=0.0)
        z_scores.sort(key=lambda item: item[1], reverse=True)
        drifted_names = [name for name, _ in z_scores[:5]]

        has_numeric_drift = len(z_scores) >= self.min_drifted_features
        has_categorical_drift = bool(cat_anomalies)
        is_stabilizing = (
            self.stabilization_flows > 0
            and observed_flows < (self.min_warmup_flows + self.stabilization_flows)
        )
        # During optional post-warmup stabilization window, suppress mild single-feature numeric
        # fluctuations (without categorical novelty) while still flagging sudden jumps or multi-feature drift.
        if (
            is_stabilizing
            and has_numeric_drift
            and not has_categorical_drift
            and len(z_scores) == 1
            and max_z < (self.drift_z_threshold * 1.5)
        ):
            has_numeric_drift = False
        is_drift = has_numeric_drift or has_categorical_drift

        anomaly_pattern: Literal["none", "warming_up", "one_off", "repeated", "sudden_shift"] = "none"
        updated_recent_count = recent_anomalies
        if is_drift:
            if record_drift_event:
                updated_recent_count = self.record_anomaly_observation(
                    host_scope=host_scope,
                    max_z=max_z,
                    n_drifted=len(z_scores) + len(cat_anomalies),
                    now_utc=now,
                )
            else:
                updated_recent_count = recent_anomalies + 1

            is_sudden = (
                len(z_scores) >= max(self.sudden_shift_min_features, self.min_drifted_features + 2)
                or max_z >= self.drift_z_threshold * self.sudden_shift_z_multiplier
                or (any(c.startswith("unseen_protocol:") for c in cat_anomalies) and len(cat_anomalies) >= 2)
            )
            if updated_recent_count >= self.repeated_anomaly_threshold:
                anomaly_pattern = "repeated"
            elif is_sudden:
                anomaly_pattern = "sudden_shift"
            else:
                anomaly_pattern = "one_off"

        if not is_drift:
            if is_stabilizing:
                note = (
                    f"Local baseline ready (cold-start stabilizing "
                    f"{observed_flows}/{self.min_warmup_flows + self.stabilization_flows} flows)."
                )
            else:
                note = "Local baseline ready."
        else:
            parts: list[str] = []
            if drifted_names:
                parts.append(f"numeric={drifted_names} (max_z={max_z:.2f})")
            if cat_anomalies:
                parts.append(f"categorical={cat_anomalies}")
            detail = "; ".join(parts)
            if anomaly_pattern == "repeated":
                note = (
                    f"Repeated behavioural drift on '{host_scope}' "
                    f"({updated_recent_count} events in {int(self.anomaly_window_seconds)}s window): {detail}."
                )
            elif anomaly_pattern == "sudden_shift":
                note = f"Sudden behavioural shift on '{host_scope}': {detail}."
            else:
                note = f"Isolated one-off behavioural deviation on '{host_scope}': {detail}."

        return BaselineAssessment(
            host_scope=host_scope,
            baseline_status="READY",
            observed_flows=observed_flows,
            warmup_required_flows=self.min_warmup_flows,
            is_anomalous_drift=is_drift,
            max_drift_z_score=round(max_z, 4),
            drifted_features=drifted_names,
            updated_baseline=False,
            baseline_age_seconds=round(elapsed_sec, 3),
            first_seen_utc=first_seen,
            last_seen_utc=last_seen,
            anomaly_pattern=anomaly_pattern,
            recent_anomaly_count=updated_recent_count,
            identity_source=identity_source,
            categorical_anomalies=cat_anomalies,
            note=note,
        )

    @staticmethod
    def _compute_robust_stats_from_samples(
        vectors: list[np.ndarray],
    ) -> dict[int, tuple[int, float, float, float, float]]:
        """Recompute outlier-trimmed Welford accumulators across warm-up samples."""
        mat = np.asarray(vectors, dtype=np.float64)
        k, n_features = mat.shape
        stats: dict[int, tuple[int, float, float, float, float]] = {}

        for idx in range(n_features):
            col = mat[:, idx]
            if k >= 5:
                med = float(np.median(col))
                mad = float(np.median(np.abs(col - med)))
                q75, q25 = np.percentile(col, [75.0, 25.0])
                iqr = float(q75 - q25)
                robust_spread = max(1.4826 * mad, 0.7413 * iqr)
                # Use conservative 8-sigma robust fence so extreme startup spikes are trimmed
                # while legitimate heavy-tailed normal variation during warm-up is retained.
                scale = max(robust_spread, 0.25 * abs(med), _feature_min_scale(idx))
                inlier_mask = np.abs(col - med) <= 8.0 * scale
                if int(np.sum(inlier_mask)) < max(3, k // 2):
                    keep_n = max(3, k // 2)
                    nearest_idx = np.argsort(np.abs(col - med))[:keep_n]
                    vals = col[nearest_idx]
                else:
                    vals = col[inlier_mask]
            else:
                vals = col

            cnt = int(vals.size)
            mean = float(np.mean(vals))
            m2 = float(np.sum((vals - mean) ** 2))
            stats[idx] = (cnt, mean, max(m2, 0.0), float(np.min(vals)), float(np.max(vals)))

        return stats

    def _update_categorical_counts_locked(
        self,
        host_scope: str,
        metadata: FlowMetadata,
        now_iso: str,
    ) -> None:
        cur = self._conn.cursor()
        pairs: list[tuple[str, str]] = []
        # Only track real transport protocols; ignore placeholder 'OTHER' (missing DataFrame metadata)
        if metadata.protocol in ("TCP", "UDP", "ICMP"):
            pairs.append(("protocol", metadata.protocol))
        if metadata.dst_port > 0:
            pairs.append(("dst_port", str(metadata.dst_port)))
        if _is_usable_ip(metadata.dst_ip):
            pairs.append(("dst_ip", metadata.dst_ip.strip()))

        for kind, val in pairs:
            cur.execute(
                """
                INSERT INTO device_categorical_stats (host_scope, category_kind, category_value, count, last_seen_utc)
                VALUES (?, ?, ?, 1, ?)
                ON CONFLICT(host_scope, category_kind, category_value) DO UPDATE SET
                    count = count + 1,
                    last_seen_utc = excluded.last_seen_utc
                """,
                (host_scope, kind, val, now_iso),
            )
            # Keep bounded categorical vocabulary per kind per device
            cur.execute(
                """
                DELETE FROM device_categorical_stats
                WHERE host_scope = ? AND category_kind = ? AND category_value NOT IN (
                    SELECT category_value FROM device_categorical_stats
                    WHERE host_scope = ? AND category_kind = ?
                    ORDER BY count DESC, last_seen_utc DESC
                    LIMIT ?
                )
                """,
                (host_scope, kind, host_scope, kind, self.max_categories_per_kind),
            )

    def update_batch_if_safe(
        self,
        updates: Sequence[tuple[Any, ...]],
        *,
        protected_scopes: Sequence[str] | set[str] | None = None,
    ) -> list[bool]:
        """Batch update local baselines atomically in a single SQLite transaction.

        Accepts 6-tuples ``(vec, host_scope, verdict, iso_score, ood_dist, now_utc)`` or
        7-tuples adding optional ``FlowMetadata`` for categorical protocol/port/IP tracking.
        """
        results: list[bool] = []
        if not updates:
            return results

        n_features = len(CANONICAL_FEATURE_NAMES)
        denom_cap = max(self.max_sample_count - 1, 1)
        alpha = 1.0 / float(self.max_sample_count)

        with self._lock:
            try:
                # Cache per host_scope: [first_seen_iso, last_seen_iso, observed_flows, stats_dict, is_new_scope, warmup_vecs, newly_graduated]
                scope_cache: dict[str, list[Any]] = {}
                categorical_events: list[tuple[str, FlowMetadata, str]] = []

                for item in updates:
                    if len(item) == 6:
                        vec_raw, host_scope, verdict, iso_score, ood_dist, now_time = item
                        meta_obj: FlowMetadata | None = None
                    elif len(item) == 7:
                        vec_raw, host_scope, verdict, iso_score, ood_dist, now_time, meta_obj = item
                    else:
                        raise ValueError(f"Expected 6- or 7-tuple update record, got length {len(item)}.")

                    if (
                        verdict is not Verdict.NORMAL
                        or iso_score >= self.anomaly_guard_threshold
                        or ood_dist >= self.ood_guard_threshold
                    ):
                        results.append(False)
                        continue

                    vec = np.asarray(vec_raw, dtype=np.float64)
                    now = _ensure_utc(now_time)
                    now_iso = now.isoformat()

                    if host_scope not in scope_cache:
                        first_seen, _, observed_flows, stats = self._get_scope_state_locked(host_scope)
                        is_new = first_seen is None
                        first_iso = now_iso if is_new else first_seen.isoformat()
                        warmup_vecs: list[np.ndarray] = []
                        if observed_flows < self.min_warmup_flows:
                            cur = self._conn.cursor()
                            cur.execute(
                                "SELECT vector_json FROM device_warmup_samples WHERE host_scope = ? ORDER BY sample_idx ASC",
                                (host_scope,),
                            )
                            warmup_vecs = [
                                np.asarray(json.loads(r[0]), dtype=np.float64) for r in cur.fetchall()
                            ]
                        scope_cache[host_scope] = [
                            first_iso,
                            now_iso,
                            observed_flows,
                            dict(stats),
                            is_new,
                            warmup_vecs,
                            False,
                        ]

                    entry = scope_cache[host_scope]
                    entry[1] = now_iso
                    prev_obs = int(entry[2])
                    new_obs = prev_obs + 1
                    entry[2] = new_obs
                    stats_dict: dict[int, tuple[int, float, float, float, float]] = entry[3]
                    warmup_vecs = entry[5]

                    if new_obs <= self.min_warmup_flows:
                        warmup_vecs.append(vec.copy())
                        if new_obs == self.min_warmup_flows:
                            # Robust median/MAD trimming across warm-up removes flow #1 or final outliers
                            stats_dict.clear()
                            stats_dict.update(self._compute_robust_stats_from_samples(warmup_vecs))
                            entry[6] = True  # Graduated out of warm-up buffer
                        else:
                            # Tentative Welford stats solely for count/storage while WARMING_UP
                            for idx in range(n_features):
                                val = float(vec[idx])
                                if idx not in stats_dict:
                                    stats_dict[idx] = (1, val, 0.0, val, val)
                                else:
                                    count, mean, m2, min_val, max_val = stats_dict[idx]
                                    new_count = count + 1
                                    delta = val - mean
                                    new_mean = mean + delta / new_count
                                    delta2 = val - new_mean
                                    stats_dict[idx] = (
                                        new_count,
                                        new_mean,
                                        max(m2 + delta * delta2, 0.0),
                                        min(min_val, val),
                                        max(max_val, val),
                                    )
                    else:
                        for idx in range(n_features):
                            val = float(vec[idx])
                            if idx not in stats_dict:
                                stats_dict[idx] = (1, val, 0.0, val, val)
                            else:
                                count, mean, m2, min_val, max_val = stats_dict[idx]
                                effective_count = min(count, self.max_sample_count)
                                std = math.sqrt(max(m2 / max(effective_count - 1, 1), 0.0))
                                scale = max(std, _feature_min_scale(idx))
                                val = float(np.clip(val, mean - 5.0 * scale, mean + 5.0 * scale))

                                new_count = count + 1
                                delta = val - mean
                                if count < self.max_sample_count:
                                    new_mean = mean + delta / new_count
                                    delta2 = val - new_mean
                                    new_m2 = max(m2 + delta * delta2, 0.0)
                                else:
                                    old_var = max(m2 / denom_cap, 0.0)
                                    new_mean = mean + alpha * delta
                                    delta2 = val - new_mean
                                    new_var = max((1.0 - alpha) * old_var + alpha * (delta * delta2), 0.0)
                                    new_m2 = new_var * denom_cap

                                stats_dict[idx] = (
                                    new_count,
                                    new_mean,
                                    new_m2,
                                    min(min_val, val),
                                    max(max_val, val),
                                )

                    if meta_obj is not None and self.enable_categorical_novelty:
                        categorical_events.append((host_scope, meta_obj, now_iso))

                    results.append(True)

                if scope_cache:
                    cur = self._conn.cursor()
                    for host_scope, (
                        first_iso,
                        last_iso,
                        observed_flows,
                        stats_dict,
                        is_new,
                        warmup_vecs,
                        graduated,
                    ) in scope_cache.items():
                        if is_new:
                            cur.execute(
                                """
                                INSERT INTO baseline_scopes (host_scope, first_seen_utc, last_seen_utc, observed_flows, warmup_required_flows)
                                VALUES (?, ?, ?, ?, ?)
                                """,
                                (host_scope, first_iso, last_iso, observed_flows, self.min_warmup_flows),
                            )
                        else:
                            cur.execute(
                                """
                                UPDATE baseline_scopes
                                SET last_seen_utc = ?, observed_flows = ?, warmup_required_flows = ?
                                WHERE host_scope = ?
                                """,
                                (last_iso, observed_flows, self.min_warmup_flows, host_scope),
                            )

                        rows_to_upsert = [
                            (host_scope, idx, cnt, mean, m2, mn, mx)
                            for idx, (cnt, mean, m2, mn, mx) in stats_dict.items()
                        ]
                        cur.executemany(
                            """
                            INSERT INTO baseline_feature_stats (host_scope, feature_idx, count, mean, m2, min_val, max_val)
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(host_scope, feature_idx) DO UPDATE SET
                                count = excluded.count,
                                mean = excluded.mean,
                                m2 = excluded.m2,
                                min_val = excluded.min_val,
                                max_val = excluded.max_val
                            """,
                            rows_to_upsert,
                        )

                        if observed_flows < self.min_warmup_flows and warmup_vecs:
                            cur.execute(
                                "DELETE FROM device_warmup_samples WHERE host_scope = ?",
                                (host_scope,),
                            )
                            cur.executemany(
                                """
                                INSERT INTO device_warmup_samples (host_scope, sample_idx, vector_json)
                                VALUES (?, ?, ?)
                                """,
                                [
                                    (host_scope, i, json.dumps(v.tolist()))
                                    for i, v in enumerate(warmup_vecs[: self.min_warmup_flows])
                                ],
                            )
                        elif graduated or observed_flows >= self.min_warmup_flows:
                            cur.execute(
                                "DELETE FROM device_warmup_samples WHERE host_scope = ?",
                                (host_scope,),
                            )

                    for host_scope, meta_obj, now_iso in categorical_events:
                        self._update_categorical_counts_locked(host_scope, meta_obj, now_iso)

                    caller_protected = {
                        s.strip() for s in (protected_scopes or ()) if s and s.strip()
                    }
                    cur.execute("SELECT host_scope FROM protected_scopes")
                    persisted_pinned = {str(r[0]) for r in cur.fetchall()}
                    all_protected_set = caller_protected | persisted_pinned
                    # Reserve up to remaining unpinned capacity slots for the most recent
                    # active batch entries so sequential warm-up isn't evicted mid-flow while
                    # preventing large batches from exceeding max_tracked_scopes (SEC-02).
                    unpinned_slots = max(0, self.max_tracked_scopes - len(all_protected_set))
                    active_candidates = [sc for sc in scope_cache.keys() if sc not in all_protected_set]
                    recent_unpinned_keep = (
                        set(active_candidates[-unpinned_slots:]) if unpinned_slots > 0 else set()
                    )
                    new_protected_count = sum(
                        1
                        for sc, entry in scope_cache.items()
                        if entry[4] and sc in all_protected_set
                    )
                    self._evict_if_over_capacity_locked(
                        protected_scopes=caller_protected | recent_unpinned_keep,
                        new_protected_count=new_protected_count,
                    )
                    self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
        return results

    def update_if_safe(
        self,
        feature_vector: np.ndarray,
        host_scope: str,
        verdict: Verdict,
        isolation_forest_score: float,
        ood_distance: float,
        now_utc: datetime | None = None,
        *,
        metadata: FlowMetadata | None = None,
    ) -> bool:
        """Update local baseline ONLY if flow is verified NORMAL and safe from poisoning."""
        rec = (
            (feature_vector, host_scope, verdict, isolation_forest_score, ood_distance, now_utc, metadata)
            if metadata is not None
            else (feature_vector, host_scope, verdict, isolation_forest_score, ood_distance, now_utc)
        )
        res = self.update_batch_if_safe([rec])
        return res[0] if res else False

    def reset_scope(self, host_scope: str) -> None:
        """Clear stored baseline statistics, warmup buffers, categorical counts, aliases, and anomaly history."""
        clean_scope = host_scope.strip()
        with self._lock:
            try:
                cur = self._conn.cursor()
                cur.execute("DELETE FROM baseline_feature_stats WHERE host_scope = ?", (clean_scope,))
                cur.execute("DELETE FROM device_anomaly_events WHERE host_scope = ?", (clean_scope,))
                cur.execute("DELETE FROM device_categorical_stats WHERE host_scope = ?", (clean_scope,))
                cur.execute("DELETE FROM device_warmup_samples WHERE host_scope = ?", (clean_scope,))
                cur.execute("DELETE FROM device_aliases WHERE canonical_scope = ?", (clean_scope,))
                cur.execute("DELETE FROM protected_scopes WHERE host_scope = ?", (clean_scope,))
                cur.execute("DELETE FROM baseline_scopes WHERE host_scope = ?", (clean_scope,))
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
