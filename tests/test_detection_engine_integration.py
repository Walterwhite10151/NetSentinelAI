"""End-to-end integration tests for DetectionEngine across all verdicts and team contracts."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from detection import (
    CANONICAL_CLASSES,
    DetectionEngine,
    FlowMetadata,
    LocalBaselineTracker,
    ProcessedFlowBatch,
    RecommendedAction,
    Verdict,
)
from detection.model_manager import ModelManager
from detection.schema import CANONICAL_FEATURE_NAMES, validate_feature_dataframe
from tests.helpers.synthetic_data import generate_synthetic_flows, make_extreme_ood_flow


def test_end_to_end_detection_pipeline_and_verdicts(
    trained_model_manager: ModelManager, tmp_path: Path
):
    bundle_dir = trained_model_manager.save_bundle(tmp_path / "model_bundle")
    loaded_manager = ModelManager.load_bundle(bundle_dir, verify_checksums=True)

    baseline = LocalBaselineTracker(
        db_path=tmp_path / "e2e_baseline.db",
        min_warmup_flows=12,
        drift_z_threshold=3.5,
    )
    engine = DetectionEngine(
        model_manager=loaded_manager,
        baseline_tracker=baseline,
        explain_mode="flagged_only",
    )

    try:
        # 1. Warm up local baseline on normal synthetic traffic
        df_eval, y_eval = generate_synthetic_flows(n_per_class=25, seed=2026)
        normal_df = df_eval[y_eval == "NORMAL"].reset_index(drop=True)
        warmup_report = engine.analyze_batch(normal_df.iloc[:24])
        assert warmup_report.total_flows == 24
        assert warmup_report.results[0].baseline_context.baseline_status == "WARMING_UP"
        assert (
            sum(1 for r in warmup_report.results if r.baseline_context.updated_baseline)
            >= baseline.min_warmup_flows
        )
        for r in warmup_report.results:
            if r.verdict in {Verdict.UNCERTAIN_REVIEW, Verdict.UNKNOWN_OOD}:
                assert r.baseline_context.updated_baseline is False

        # 2. Evaluate held-out normal & attack classes via ProcessedFlowBatch contract
        test_rows = []
        test_meta = []
        expected_labels = []
        for cls_name in CANONICAL_CLASSES:
            cls_df = df_eval[y_eval == cls_name].reset_index(drop=True)
            row = cls_df.iloc[-1]
            test_rows.append([float(row[c]) for c in CANONICAL_FEATURE_NAMES])
            test_meta.append(
                FlowMetadata(
                    flow_id=f"flow-{cls_name}",
                    src_ip="10.0.0.5",
                    dst_ip="192.168.1.50",
                    src_port=45000,
                    dst_port=443,
                    protocol="TCP",
                    host_scope="global",
                )
            )
            expected_labels.append(cls_name)

        # Add an extreme OOD flow
        test_rows.append(make_extreme_ood_flow().tolist())
        test_meta.append(FlowMetadata(flow_id="flow-OOD", host_scope="global"))
        expected_labels.append("OOD")

        batch = ProcessedFlowBatch(records=test_meta, features=test_rows)
        report = engine.analyze_batch(batch)
        assert report.total_flows == len(test_rows)

        by_id = {r.flow_id: r for r in report.results}

        # Normal flow should be classified NORMAL with no SHAP explanation (flagged_only)
        assert by_id["flow-NORMAL"].verdict is Verdict.NORMAL
        assert by_id["flow-NORMAL"].explanation is None
        assert by_id["flow-NORMAL"].recommended_action is RecommendedAction.LOG_ONLY

        # Each attack class should be flagged MALICIOUS with matching attack_category & SHAP
        for atk_cls in [c for c in CANONICAL_CLASSES if c != "NORMAL"]:
            res = by_id[f"flow-{atk_cls}"]
            assert res.verdict is Verdict.MALICIOUS
            assert res.attack_category == atk_cls
            assert res.explanation is not None
            assert "do NOT constitute proof" in res.explanation.disclaimer
            assert res.baseline_context.updated_baseline is False

        # Extreme OOD flow must be UNKNOWN_OOD with diagnostic explanation (not xgb_binary)
        assert by_id["flow-OOD"].verdict is Verdict.UNKNOWN_OOD
        assert by_id["flow-OOD"].attack_category is None
        assert by_id["flow-OOD"].explanation is not None
        assert by_id["flow-OOD"].explanation.model_used == "ood_reference_diagnostics"
        assert len(by_id["flow-OOD"].explanation.top_risk_drivers) > 0

        # 3. Verify single-flow API works and local drift triggers UNUSUAL_BEHAVIOUR
        single_normal = normal_df.iloc[0].to_numpy(dtype=np.float64)
        res_single = engine.analyze_single(
            single_normal, metadata=FlowMetadata(flow_id="single-1", host_scope="global")
        )
        assert res_single.verdict is Verdict.NORMAL
        assert res_single.baseline_context.baseline_status == "READY"

        # Perturb a flow moderately so supervised classifiers stay NORMAL-ish while
        # local baseline detects behavioural drift -> UNUSUAL_BEHAVIOUR (not MALICIOUS!)
        drifted = single_normal.copy()
        drifted[CANONICAL_FEATURE_NAMES.index("total_bwd_bytes")] *= 18.0
        drifted[CANONICAL_FEATURE_NAMES.index("flow_bytes_per_sec")] *= 12.0
        res_drift = engine.analyze_single(
            drifted, metadata=FlowMetadata(flow_id="drift-1", host_scope="global")
        )
        assert res_drift.verdict in {Verdict.UNUSUAL_BEHAVIOUR, Verdict.UNKNOWN_OOD}
        assert res_drift.verdict is not Verdict.MALICIOUS
        assert res_drift.baseline_context.updated_baseline is False
    finally:
        baseline.close()


def test_invalid_row_quarantine_and_engine_modes(trained_model_manager: ModelManager):
    """Verify out-of-range/NaN rows are safely quarantined without crashing valid rows in the batch."""
    df_eval, y_eval = generate_synthetic_flows(n_per_class=3, seed=707)
    normal_row = df_eval[y_eval == "NORMAL"].iloc[0].to_numpy(dtype=np.float64)
    dos_row = df_eval[y_eval == "DOS_DDOS"].iloc[0].to_numpy(dtype=np.float64)

    # Row 1: TSO/GSO oversized packet (> 65535)
    tso_row = normal_row.copy()
    tso_row[CANONICAL_FEATURE_NAMES.index("packet_len_max")] = 72000.0

    # Row 2: Mutually exclusive protocol flags (is_tcp=1 and is_udp=1)
    bad_proto_row = normal_row.copy()
    bad_proto_row[CANONICAL_FEATURE_NAMES.index("is_tcp")] = 1.0
    bad_proto_row[CANONICAL_FEATURE_NAMES.index("is_udp")] = 1.0

    # Row 3: NaN injection
    nan_row = normal_row.copy()
    nan_row[CANONICAL_FEATURE_NAMES.index("flow_bytes_per_sec")] = float("nan")

    batch = ProcessedFlowBatch(
        records=[
            FlowMetadata(flow_id="valid-normal"),
            FlowMetadata(flow_id="invalid-tso"),
            FlowMetadata(flow_id="valid-dos"),
            FlowMetadata(flow_id="invalid-proto"),
            FlowMetadata(flow_id="invalid-nan"),
        ],
        features=[
            normal_row.tolist(),
            tso_row.tolist(),
            dos_row.tolist(),
            bad_proto_row.tolist(),
            nan_row.tolist(),
        ],
    )

    # Test with baseline_tracker=None and explain_mode="all"
    engine_all = DetectionEngine(
        model_manager=trained_model_manager,
        baseline_tracker=None,
        explain_mode="all",
    )
    report = engine_all.analyze_batch(batch)
    assert report.total_flows == 5
    by_id = {r.flow_id: r for r in report.results}

    # Valid rows succeed cleanly and receive explanations under explain_mode="all"
    assert by_id["valid-normal"].verdict is Verdict.NORMAL
    assert by_id["valid-normal"].explanation is not None
    assert by_id["valid-dos"].verdict is Verdict.MALICIOUS
    assert by_id["valid-dos"].attack_category == "DOS_DDOS"

    # Invalid rows are quarantined to UNKNOWN_OOD without crashing the batch
    for bad_id in ("invalid-tso", "invalid-proto", "invalid-nan"):
        res = by_id[bad_id]
        assert res.verdict is Verdict.UNKNOWN_OOD
        assert res.recommended_action is RecommendedAction.ANALYST_REVIEW
        assert "INVALID_ROW_SCHEMA_REJECTION" in res.decision_breakdown.triggered_gates
        assert res.explanation is not None
        assert res.explanation.model_used == "ood_reference_diagnostics"

    # Test explain_mode="none" suppresses all explanations
    engine_none = DetectionEngine(
        model_manager=trained_model_manager,
        baseline_tracker=None,
        explain_mode="none",
    )
    report_none = engine_none.analyze_batch(batch)
    assert all(r.explanation is None for r in report_none.results)
