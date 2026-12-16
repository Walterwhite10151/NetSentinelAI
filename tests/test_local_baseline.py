"""Tests for SQLite LocalBaselineTracker: warm-up, persistence, drift & anti-poisoning."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np

from detection.local_baseline import LocalBaselineTracker
from detection.schema import CANONICAL_FEATURE_NAMES, Verdict
from detection.schema import validate_feature_dataframe
from tests.helpers.synthetic_data import generate_synthetic_flows


def test_warmup_suppresses_drift_and_persists_in_sqlite(tmp_path: Path):
    db_path = tmp_path / "baseline.db"
    df, labels = generate_synthetic_flows(n_per_class=30, seed=55)
    normal_X = validate_feature_dataframe(df[labels == "NORMAL"])

    tracker = LocalBaselineTracker(db_path=db_path, min_warmup_flows=15, drift_z_threshold=3.5)
    t0 = datetime(2026, 12, 16, 10, 0, 0, tzinfo=timezone.utc)

    # First 14 normal flows: still warming up
    for i in range(14):
        assessment = tracker.assess_flow(normal_X[i], host_scope="laptop-en0", now_utc=t0)
        assert assessment.baseline_status == "WARMING_UP"
        assert assessment.is_anomalous_drift is False
        updated = tracker.update_if_safe(
            normal_X[i],
            host_scope="laptop-en0",
            verdict=Verdict.NORMAL,
            isolation_forest_score=0.2,
            ood_distance=1.0,
            now_utc=t0,
        )
        assert updated is True

    # Even an extreme shifted vector during warm-up does NOT emit drift alert
    shifted = normal_X[0].copy()
    shifted[CANONICAL_FEATURE_NAMES.index("flow_bytes_per_sec")] *= 100.0
    pre_ready = tracker.assess_flow(shifted, host_scope="laptop-en0", now_utc=t0)
    assert pre_ready.baseline_status == "WARMING_UP"
    assert pre_ready.is_anomalous_drift is False

    # 15th normal flow completes warm-up
    tracker.update_if_safe(
        normal_X[14],
        host_scope="laptop-en0",
        verdict=Verdict.NORMAL,
        isolation_forest_score=0.2,
        ood_distance=1.0,
        now_utc=t0,
    )
    tracker.close()

    # Reopen SQLite database from disk to verify persistence across restarts
    reopened = LocalBaselineTracker(db_path=db_path, min_warmup_flows=15, drift_z_threshold=3.5)
    try:
        ready_normal = reopened.assess_flow(normal_X[15], host_scope="laptop-en0", now_utc=t0)
        assert ready_normal.baseline_status == "READY"
        assert ready_normal.observed_flows == 15
        assert ready_normal.is_anomalous_drift is False

        ready_shifted = reopened.assess_flow(shifted, host_scope="laptop-en0", now_utc=t0)
        assert ready_shifted.baseline_status == "READY"
        assert ready_shifted.is_anomalous_drift is True
        assert "flow_bytes_per_sec" in ready_shifted.drifted_features
        assert ready_shifted.max_drift_z_score >= 3.5
    finally:
        reopened.close()


def test_time_based_warmup_and_anti_poisoning_guard(tmp_path: Path):
    db_path = tmp_path / "guard.db"
    df, labels = generate_synthetic_flows(n_per_class=20, seed=66)
    normal_X = validate_feature_dataframe(df[labels == "NORMAL"])
    dos_X = validate_feature_dataframe(df[labels == "DOS_DDOS"])

    tracker = LocalBaselineTracker(
        db_path=db_path,
        min_warmup_flows=5,
        min_warmup_seconds=60.0,
    )
    t0 = datetime(2026, 12, 16, 10, 0, 0, tzinfo=timezone.utc)
    try:
        for i in range(5):
            tracker.update_if_safe(
                normal_X[i],
                host_scope="eth0",
                verdict=Verdict.NORMAL,
                isolation_forest_score=0.2,
                ood_distance=1.0,
                now_utc=t0,
            )

        # Flow count satisfied (5), but elapsed time < 60s -> still WARMING_UP
        early_check = tracker.assess_flow(
            dos_X[0], host_scope="eth0", now_utc=t0 + timedelta(seconds=10)
        )
        assert early_check.baseline_status == "WARMING_UP"

        # After 65s -> READY
        later_check = tracker.assess_flow(
            dos_X[0], host_scope="eth0", now_utc=t0 + timedelta(seconds=65)
        )
        assert later_check.baseline_status == "READY"

        # Anti-poisoning: MALICIOUS, high IsolationForest, or high OOD must NOT update baseline
        assert (
            tracker.update_if_safe(
                dos_X[0],
                host_scope="eth0",
                verdict=Verdict.MALICIOUS,
                isolation_forest_score=0.2,
                ood_distance=1.0,
            )
            is False
        )
        assert (
            tracker.update_if_safe(
                normal_X[6],
                host_scope="eth0",
                verdict=Verdict.NORMAL,
                isolation_forest_score=0.90,
                ood_distance=1.0,
            )
            is False
        )
        assert (
            tracker.update_if_safe(
                normal_X[7],
                host_scope="eth0",
                verdict=Verdict.NORMAL,
                isolation_forest_score=0.2,
                ood_distance=7.0,
            )
            is False
        )

        # Observed count must remain 5
        after_check = tracker.assess_flow(
            normal_X[0], host_scope="eth0", now_utc=t0 + timedelta(seconds=65)
        )
        assert after_check.observed_flows == 5
    finally:
        tracker.close()


def test_batched_ewma_adaptation_multi_scope_and_reset(tmp_path: Path):
    """Verify batched updates, non-freezing EWMA adaptation past max_sample_count, multi-scope isolation, and reset."""
    db_path = tmp_path / "ewma.db"
    df, labels = generate_synthetic_flows(n_per_class=40, seed=123)
    normal_X = validate_feature_dataframe(df[labels == "NORMAL"])
    t0 = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)

    tracker = LocalBaselineTracker(
        db_path=db_path,
        min_warmup_flows=5,
        max_sample_count=10,
        drift_z_threshold=3.5,
        min_drifted_features=2,
    )
    try:
        # Feed 25 flows (> max_sample_count=10) in a single batched transaction for scope-A
        base_vec = normal_X[0].copy()
        batch_a = [
            (base_vec, "scope-A", Verdict.NORMAL, 0.1, 0.5, t0)
            for _ in range(25)
        ]
        flags = tracker.update_batch_if_safe(batch_a)
        assert all(flags)

        # Scope-B must remain completely isolated and WARMING_UP
        b_status = tracker.assess_flow(base_vec, host_scope="scope-B", now_utc=t0)
        assert b_status.baseline_status == "WARMING_UP"
        assert b_status.observed_flows == 0

        # Shift legitimate traffic moderately on scope-A and feed enough EWMA updates:
        # Because max_sample_count=10, the baseline must adapt rather than freeze forever.
        shifted_regime = base_vec.copy()
        bps_idx = CANONICAL_FEATURE_NAMES.index("flow_bytes_per_sec")
        shifted_regime[bps_idx] = base_vec[bps_idx] * 2.5

        for _ in range(40):
            tracker.update_if_safe(
                shifted_regime,
                host_scope="scope-A",
                verdict=Verdict.NORMAL,
                isolation_forest_score=0.2,
                ood_distance=1.0,
                now_utc=t0,
            )

        adapted = tracker.assess_flow(shifted_regime, host_scope="scope-A", now_utc=t0)
        assert adapted.baseline_status == "READY"
        assert adapted.observed_flows == 65
        assert adapted.is_anomalous_drift is False

        # min_drifted_features=2: perturbing only 1 feature should NOT flag drift
        one_feat = shifted_regime.copy()
        one_feat[CANONICAL_FEATURE_NAMES.index("total_fwd_bytes")] *= 50.0
        one_assess = tracker.assess_flow(one_feat, host_scope="scope-A", now_utc=t0)
        assert one_assess.is_anomalous_drift is False

        # Perturbing 2 features SHOULD flag drift
        two_feat = one_feat.copy()
        two_feat[CANONICAL_FEATURE_NAMES.index("total_bwd_bytes")] *= 50.0
        two_assess = tracker.assess_flow(two_feat, host_scope="scope-A", now_utc=t0)
        assert two_assess.is_anomalous_drift is True
        assert len(two_assess.drifted_features) >= 2

        # Reset scope-A returns it cleanly to WARMING_UP
        tracker.reset_scope("scope-A")
        after_reset = tracker.assess_flow(shifted_regime, host_scope="scope-A", now_utc=t0)
        assert after_reset.baseline_status == "WARMING_UP"
        assert after_reset.observed_flows == 0
    finally:
        tracker.close()
