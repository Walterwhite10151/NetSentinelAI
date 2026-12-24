"""SQLite-backed local behavioural baseline tracker with warm-up and anti-poisoning guards.

Design invariants:
- Cross-platform local persistence using standard Python sqlite3 and pathlib.
- Per-device behavioural partitioning using stable identifiers (``device_id`` / MAC
  alias mapping) rather than relying solely on ephemeral DHCP IP addresses; NAT,
  shared-gateway, and IP-churn limitations are explicitly surfaced via ``identity_source``.
- Bounded memory & SQLite footprint via O(1) online Welford/EWMA accumulators per
  canonical feature plus LRU/oldest-least-observed eviction at ``max_tracked_scopes``.
- Distinguishes one-off unusual flows, repeated anomalous bursts, gradual legitimate
  EWMA adaptation, and sudden multi-feature suspicious shifts.
- Anti-poisoning guard only incorporates verified NORMAL, low-anomaly, in-distribution flows.
- Strictly local and passive-only: stores zero packet payloads, never transmits telemetry
  externally, and NEVER retrains global supervised classifiers.
"""

from __future__ import annotations

import math
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal, Sequence

import numpy as np

from detection.contracts import BaselineAssessment, FlowMetadata
from detection.schema import CANONICAL_FEATURE_NAMES, CANONICAL_FEATURE_SPECS, Verdict


def _feature_min_scale(idx: int) -> float:
    """Return a conservative minimum scale per feature to prevent zero-variance z-score explosions."""
    spec = CANONICAL_FEATURE_SPECS[idx]
    if spec.max_value <= 2.0:
        # Binary flags, flag ratios, and port buckets: avoid flagging a single legitimate flag/protocol change.
        return 0.5
    if spec.unit == "count":
        return 1.5
    if spec.unit in ("ms", "B/s", "bytes"):
        return 25.0
    return 1.0


class LocalBaselineTracker:
    """Tracks per-environment/host flow behaviour in SQLite and detects local drift safely."""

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

        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self.min_warmup_flows = min_warmup_flows
        self.min_warmup_seconds = min_warmup_seconds
        self.drift_z_threshold = drift_z_threshold
        self.anomaly_guard_threshold = anomaly_guard_threshold
        self.ood_guard_threshold = ood_guard_threshold
        self.min_drifted_features = min_drifted_features
        self.max_sample_count = max_sample_count  # Caps effective N so 1/N does not freeze adaptation
        self.max_tracked_scopes = max_tracked_scopes
        self.repeated_anomaly_threshold = repeated_anomaly_threshold
        self.anomaly_window_seconds = anomaly_window_seconds
        self.sudden_shift_min_features = sudden_shift_min_features
        self.sudden_shift_z_multiplier = sudden_shift_z_multiplier

        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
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
                    updated_utc TEXT NOT NULL
                )
                """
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
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def _get_scope_state(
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
        first_seen = datetime.fromisoformat(row[0])
        last_seen = datetime.fromisoformat(row[1])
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
    ) -> None:
        """Bind a secondary alias (e.g. 'ip:192.168.1.50' or 'mac:aa:bb:...') to a stable device scope.

        Handles DHCP lease changes without losing the device's learned SQLite baseline.
        Under NAT / shared gateways, multiple physical devices behind one public IP share
        an IP address; callers should prefer hardware ``device_id`` or ``src_mac`` whenever
        available rather than ephemeral IP-only scoping.
        """
        clean_alias = alias_key.strip()
        clean_scope = canonical_scope.strip()
        if not clean_alias or not clean_scope:
            raise ValueError("alias_key and canonical_scope must be non-empty strings.")
        now_iso = (now_utc or datetime.now(timezone.utc)).isoformat()
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                INSERT INTO device_aliases (alias_key, canonical_scope, identity_type, updated_utc)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(alias_key) DO UPDATE SET
                    canonical_scope = excluded.canonical_scope,
                    identity_type = excluded.identity_type,
                    updated_utc = excluded.updated_utc
                """,
                (clean_alias, clean_scope, identity_type, now_iso),
            )
            self._conn.commit()

    def rebind_device_ip(
        self,
        canonical_scope: str,
        new_src_ip: str,
        old_src_ip: str | None = None,
        src_mac: str | None = None,
        now_utc: datetime | None = None,
    ) -> str:
        """Rebind a device's ephemeral DHCP IP alias to its stable baseline scope."""
        now = now_utc or datetime.now(timezone.utc)
        if old_src_ip and old_src_ip.strip():
            with self._lock:
                cur = self._conn.cursor()
                cur.execute(
                    "DELETE FROM device_aliases WHERE alias_key = ? AND canonical_scope = ?",
                    (f"ip:{old_src_ip.strip()}", canonical_scope.strip()),
                )
                self._conn.commit()
        if src_mac and src_mac.strip():
            self.register_device_alias(
                f"mac:{src_mac.strip().lower()}",
                canonical_scope=canonical_scope,
                identity_type="mac_address",
                now_utc=now,
            )
        if new_src_ip and new_src_ip.strip() and new_src_ip.strip() != "0.0.0.0":
            self.register_device_alias(
                f"ip:{new_src_ip.strip()}",
                canonical_scope=canonical_scope,
                identity_type="rebound_dhcp_ip",
                now_utc=now,
            )
        return canonical_scope.strip()

    def _lookup_alias(self, alias_key: str) -> tuple[str, str] | None:
        cur = self._conn.cursor()
        cur.execute(
            "SELECT canonical_scope, identity_type FROM device_aliases WHERE alias_key = ?",
            (alias_key,),
        )
        row = cur.fetchone()
        if row is None:
            return None
        return str(row[0]), str(row[1])

    def resolve_scope_for_metadata(
        self,
        metadata: FlowMetadata | None = None,
        *,
        host_scope: str | None = None,
        allow_ephemeral_ip_fallback: bool = False,
    ) -> tuple[str, str]:
        """Resolve a stable local baseline scope and identity_source from FlowMetadata.

        Precedence:
        1. Explicit ``metadata.device_id`` (or registered alias).
        2. Explicit ``metadata.src_mac`` (or registered MAC alias).
        3. Explicit non-generic ``host_scope`` (including explicit partition keys).
        4. Registered ``ip:<src_ip>`` alias (from DHCP/device rebinding).
        5. Optional ephemeral ``ip:<src_ip>`` fallback when ``allow_ephemeral_ip_fallback=True``.
        6. Explicit generic interface/default or missing-identity fallback.
        """
        raw_scope = (
            host_scope.strip()
            if host_scope and host_scope.strip()
            else (metadata.host_scope.strip() if metadata and metadata.host_scope else "")
        )
        if metadata is not None:
            with self._lock:
                if metadata.device_id and metadata.device_id.strip():
                    dev_key = f"device:{metadata.device_id.strip()}"
                    aliased = self._lookup_alias(dev_key)
                    if aliased is not None:
                        return aliased
                    return dev_key, "device_id"

                if metadata.src_mac and metadata.src_mac.strip():
                    mac_key = f"mac:{metadata.src_mac.strip().lower()}"
                    aliased = self._lookup_alias(mac_key)
                    if aliased is not None:
                        return aliased
                    return mac_key, "mac_address"

                if metadata.src_ip and metadata.src_ip.strip() and metadata.src_ip.strip() != "0.0.0.0":
                    ip_key = f"ip:{metadata.src_ip.strip()}"
                    aliased = self._lookup_alias(ip_key)
                    if aliased is not None and raw_scope in ("", "global", "default"):
                        return aliased[0], "dhcp_rebound_alias"

        if raw_scope and raw_scope not in ("global", "default"):
            return raw_scope, "explicit_scope"

        if (
            allow_ephemeral_ip_fallback
            and metadata is not None
            and metadata.src_ip
            and metadata.src_ip.strip()
            and metadata.src_ip.strip() != "0.0.0.0"
        ):
            return f"ip:{metadata.src_ip.strip()}", "src_ip_ephemeral_dhcp_warning"

        if raw_scope:
            return raw_scope, "missing_identity_fallback"
        return "unidentified_device", "missing_identity_fallback"

    def _evict_if_over_capacity_locked(self) -> None:
        """Keep SQLite tracked scopes bounded by evicting oldest inactive entries."""
        cur = self._conn.cursor()
        cur.execute("SELECT COUNT(*) FROM baseline_scopes")
        total = int(cur.fetchone()[0])
        excess = total - self.max_tracked_scopes
        if excess <= 0:
            return
        cur.execute(
            """
            SELECT host_scope FROM baseline_scopes
            ORDER BY last_seen_utc ASC, observed_flows ASC
            LIMIT ?
            """,
            (excess,),
        )
        victims = [str(r[0]) for r in cur.fetchall()]
        for victim in victims:
            cur.execute("DELETE FROM baseline_feature_stats WHERE host_scope = ?", (victim,))
            cur.execute("DELETE FROM device_anomaly_events WHERE host_scope = ?", (victim,))
            cur.execute("DELETE FROM device_aliases WHERE canonical_scope = ?", (victim,))
            cur.execute("DELETE FROM baseline_scopes WHERE host_scope = ?", (victim,))

    def _count_and_prune_recent_anomalies_locked(
        self, host_scope: str, now: datetime
    ) -> int:
        cutoff_iso = (now - timedelta(seconds=self.anomaly_window_seconds)).isoformat()
        cur = self._conn.cursor()
        cur.execute(
            "DELETE FROM device_anomaly_events WHERE host_scope = ? AND event_utc < ?",
            (host_scope, cutoff_iso),
        )
        cur.execute(
            "SELECT COUNT(*) FROM device_anomaly_events WHERE host_scope = ?",
            (host_scope,),
        )
        return int(cur.fetchone()[0])

    def record_anomaly_observation(
        self,
        host_scope: str,
        max_z: float,
        n_drifted: int,
        now_utc: datetime | None = None,
    ) -> int:
        """Record an anomalous flow observation in bounded history without altering baseline stats."""
        now = now_utc or datetime.now(timezone.utc)
        now_iso = now.isoformat()
        with self._lock:
            self._count_and_prune_recent_anomalies_locked(host_scope, now)
            cur = self._conn.cursor()
            cur.execute(
                """
                INSERT INTO device_anomaly_events (host_scope, event_utc, max_z, n_drifted)
                VALUES (?, ?, ?, ?)
                """,
                (host_scope, now_iso, float(max_z), int(n_drifted)),
            )
            # Keep at most 50 recent events per scope for O(1) bounded storage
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
            self._conn.commit()
            return self._count_and_prune_recent_anomalies_locked(host_scope, now)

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
            first_dt = datetime.fromisoformat(row[1])
            last_dt = datetime.fromisoformat(row[2])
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
            first_seen, last_seen, observed_flows, stats = self._get_scope_state(host_scope)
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
    ) -> BaselineAssessment:
        """Assess whether a flow deviates from the device baseline without updating normal stats."""
        vec = np.asarray(feature_vector, dtype=np.float64)
        if vec.shape != (len(CANONICAL_FEATURE_NAMES),):
            raise ValueError(
                f"Expected feature vector of length {len(CANONICAL_FEATURE_NAMES)}, got {vec.shape}."
            )

        now = now_utc or datetime.now(timezone.utc)
        with self._lock:
            first_seen, last_seen, observed_flows, stats = self._get_scope_state(host_scope)
            recent_anomalies = self._count_and_prune_recent_anomalies_locked(host_scope, now)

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
        is_drift = len(z_scores) >= self.min_drifted_features

        anomaly_pattern: Literal["none", "warming_up", "one_off", "repeated", "sudden_shift"] = "none"
        updated_recent_count = recent_anomalies
        if is_drift:
            if record_drift_event:
                updated_recent_count = self.record_anomaly_observation(
                    host_scope=host_scope,
                    max_z=max_z,
                    n_drifted=len(z_scores),
                    now_utc=now,
                )
            else:
                updated_recent_count = recent_anomalies + 1

            is_sudden = (
                len(z_scores) >= max(self.sudden_shift_min_features, self.min_drifted_features + 2)
                or max_z >= self.drift_z_threshold * self.sudden_shift_z_multiplier
            )
            if updated_recent_count >= self.repeated_anomaly_threshold and not is_sudden:
                anomaly_pattern = "repeated"
            elif is_sudden and updated_recent_count >= self.repeated_anomaly_threshold:
                anomaly_pattern = "repeated"
            elif is_sudden:
                anomaly_pattern = "sudden_shift"
            else:
                anomaly_pattern = "one_off"

        if not is_drift:
            note = "Local baseline ready."
        elif anomaly_pattern == "repeated":
            note = (
                f"Repeated behavioural drift on '{host_scope}' "
                f"({updated_recent_count} events in {int(self.anomaly_window_seconds)}s window)."
            )
        elif anomaly_pattern == "sudden_shift":
            note = (
                f"Sudden multi-feature behavioural shift on '{host_scope}' "
                f"(n_drifted={len(z_scores)}, max_z={max_z:.2f})."
            )
        else:
            note = f"Isolated one-off behavioural drift outside local profile on '{host_scope}'."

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
            note=note,
        )

    def update_batch_if_safe(
        self,
        updates: Sequence[tuple[np.ndarray, str, Verdict, float, float, Any]],
    ) -> list[bool]:
        """Batch update local baseline in a single SQLite transaction.

        Accumulates all safe updates per host_scope in memory and flushes once per scope
        using executemany + a single commit to avoid per-flow write amplification.

        Each tuple contains: (feature_vector, host_scope, verdict, iso_score, ood_dist, now_utc)
        Returns: list of booleans indicating whether each row updated the baseline.
        """
        results: list[bool] = []
        if not updates:
            return results

        n_features = len(CANONICAL_FEATURE_NAMES)
        denom_cap = max(self.max_sample_count - 1, 1)
        alpha = 1.0 / float(self.max_sample_count)

        with self._lock:
            # Cache per host_scope: [first_seen_iso, last_seen_iso, observed_flows, stats_dict, is_new_scope]
            scope_cache: dict[str, list[Any]] = {}

            for vec_raw, host_scope, verdict, iso_score, ood_dist, now_time in updates:
                if (
                    verdict is not Verdict.NORMAL
                    or iso_score >= self.anomaly_guard_threshold
                    or ood_dist >= self.ood_guard_threshold
                ):
                    results.append(False)
                    continue

                vec = np.asarray(vec_raw, dtype=np.float64)
                now = now_time or datetime.now(timezone.utc)
                now_iso = now.isoformat() if hasattr(now, "isoformat") else str(now)

                if host_scope not in scope_cache:
                    first_seen, _, observed_flows, stats = self._get_scope_state(host_scope)
                    is_new = first_seen is None
                    first_iso = now_iso if is_new else first_seen.isoformat()
                    scope_cache[host_scope] = [first_iso, now_iso, observed_flows, dict(stats), is_new]

                entry = scope_cache[host_scope]
                entry[1] = now_iso
                entry[2] += 1
                stats_dict: dict[int, tuple[int, float, float, float, float]] = entry[3]

                for idx in range(n_features):
                    val = float(vec[idx])
                    if idx not in stats_dict:
                        stats_dict[idx] = (1, val, 0.0, val, val)
                    else:
                        count, mean, m2, min_val, max_val = stats_dict[idx]
                        effective_count = min(count, self.max_sample_count)
                        std = math.sqrt(max(m2 / max(effective_count - 1, 1), 0.0))
                        scale = max(std, _feature_min_scale(idx))
                        # Winsorization protection against unverified outliers (active even during warm-up)
                        val = float(np.clip(val, mean - 5.0 * scale, mean + 5.0 * scale))

                        new_count = count + 1
                        delta = val - mean
                        if count < self.max_sample_count:
                            # Exact online Welford update during initial sample window
                            new_mean = mean + delta / new_count
                            delta2 = val - new_mean
                            new_m2 = max(m2 + delta * delta2, 0.0)
                        else:
                            # Smooth EWMA transition once count reaches max_sample_count so
                            # adaptation never freezes while variance remains properly scaled.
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

                results.append(True)

            if scope_cache:
                cur = self._conn.cursor()
                for host_scope, (first_iso, last_iso, observed_flows, stats_dict, is_new) in scope_cache.items():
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
                self._evict_if_over_capacity_locked()
                self._conn.commit()
        return results

    def update_if_safe(
        self,
        feature_vector: np.ndarray,
        host_scope: str,
        verdict: Verdict,
        isolation_forest_score: float,
        ood_distance: float,
        now_utc: datetime | None = None,
    ) -> bool:
        """Update local baseline ONLY if flow is verified NORMAL and safe from poisoning."""
        res = self.update_batch_if_safe([(feature_vector, host_scope, verdict, isolation_forest_score, ood_distance, now_utc)])
        return res[0] if res else False

    def reset_scope(self, host_scope: str) -> None:
        """Clear stored baseline statistics and anomaly history for a given device/host scope."""
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("DELETE FROM baseline_feature_stats WHERE host_scope = ?", (host_scope,))
            cur.execute("DELETE FROM device_anomaly_events WHERE host_scope = ?", (host_scope,))
            cur.execute("DELETE FROM baseline_scopes WHERE host_scope = ?", (host_scope,))
            self._conn.commit()
