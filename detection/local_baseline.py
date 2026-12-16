"""SQLite-backed local behavioural baseline tracker with warm-up and anti-poisoning guards.

Design invariants:
- Cross-platform local persistence using standard Python sqlite3 and pathlib.
- Safe warm-up phase suppresses drift alerts until sufficient benign history exists.
- Anti-poisoning guard only incorporates verified NORMAL, low-anomaly, in-distribution flows.
- Strictly decoupled from ModelManager: NEVER retrains global supervised classifiers.
"""

from __future__ import annotations

import math
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import numpy as np

from detection.contracts import BaselineAssessment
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
    ) -> None:
        if min_warmup_flows < 2:
            raise ValueError("min_warmup_flows must be at least 2 for variance estimation.")
        if max_sample_count < 2:
            raise ValueError("max_sample_count must be at least 2 for variance estimation.")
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
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def _get_scope_state(
        self, host_scope: str
    ) -> tuple[datetime | None, int, dict[int, tuple[int, float, float, float, float]]]:
        cur = self._conn.cursor()
        cur.execute(
            "SELECT first_seen_utc, observed_flows FROM baseline_scopes WHERE host_scope = ?",
            (host_scope,),
        )
        row = cur.fetchone()
        if row is None:
            return None, 0, {}
        first_seen = datetime.fromisoformat(row[0])
        observed_flows = int(row[1])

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
        return first_seen, observed_flows, stats

    def assess_flow(
        self,
        feature_vector: np.ndarray,
        host_scope: str = "global",
        now_utc: datetime | None = None,
    ) -> BaselineAssessment:
        """Assess whether a flow deviates from the local baseline without mutating state."""
        vec = np.asarray(feature_vector, dtype=np.float64)
        if vec.shape != (len(CANONICAL_FEATURE_NAMES),):
            raise ValueError(
                f"Expected feature vector of length {len(CANONICAL_FEATURE_NAMES)}, got {vec.shape}."
            )

        now = now_utc or datetime.now(timezone.utc)
        with self._lock:
            first_seen, observed_flows, stats = self._get_scope_state(host_scope)

        elapsed_sec = (now - first_seen).total_seconds() if first_seen is not None else 0.0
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

        return BaselineAssessment(
            host_scope=host_scope,
            baseline_status="READY",
            observed_flows=observed_flows,
            warmup_required_flows=self.min_warmup_flows,
            is_anomalous_drift=is_drift,
            max_drift_z_score=round(max_z, 4),
            drifted_features=drifted_names,
            updated_baseline=False,
            note="Local baseline ready." if not is_drift else "Behavioural drift outside local profile.",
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
                    first_seen, observed_flows, stats = self._get_scope_state(host_scope)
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
        """Clear stored baseline statistics for a given host scope."""
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("DELETE FROM baseline_feature_stats WHERE host_scope = ?", (host_scope,))
            cur.execute("DELETE FROM baseline_scopes WHERE host_scope = ?", (host_scope,))
            self._conn.commit()
