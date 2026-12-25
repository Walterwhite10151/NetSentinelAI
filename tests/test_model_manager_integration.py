"""Integration tests verifying exported training bundles load into actual ModelManager & DetectionEngine."""

from __future__ import annotations

from pathlib import Path

import numpy as np

from detection import (
    DetectionEngine,
    FlowMetadata,
    LocalBaselineTracker,
    ModelManager,
    OODReferenceStats,
    ProcessedFlowBatch,
    Verdict,
)
from detection.schema import CANONICAL_CLASSES, CANONICAL_FEATURE_NAMES, CANONICAL_SCHEMA_HASH, validate_feature_dataframe
from tests.helpers.synthetic_data import generate_synthetic_flows, make_extreme_ood_flow
from training.config import (
    ArtifactExportConfig,
    EvaluationConfig,
    ModelSearchConfig,
    ModelTrainingConfig,
    ThresholdOptimizationConfig,
    TrainingPipelineConfig,
)
from training.dataset_loader import PreparedDatasetSplits, audit_feature_matrix
from training.training_pipeline import TrainingPipeline


def test_trained_bundle_integrates_with_model_manager_and_detection_engine(tmp_path: Path):
    df, y = generate_synthetic_flows(n_per_class=30, seed=64)
    X = validate_feature_dataframe(df)
    n = len(X)
    n_tr, n_va = int(0.7 * n), int(0.85 * n)

    splits = PreparedDatasetSplits(
        source_dir=str(tmp_path),
        dataset_source="synthetic_integration_fixture",
        byte_semantics="l3_ip_total",
        schema_version="2.0.0",
        schema_hash=CANONICAL_SCHEMA_HASH,
        X_train=X[:n_tr],
        y_train=y[:n_tr],
        X_val=X[n_tr:n_va],
        y_val=y[n_tr:n_va],
        X_test=X[n_va:],
        y_test=y[n_va:],
        manifest={},
        audits={
            "train": audit_feature_matrix(X[:n_tr], y[:n_tr], "train"),
            "val": audit_feature_matrix(X[n_tr:n_va], y[n_tr:n_va], "val"),
            "test": audit_feature_matrix(X[n_va:], y[n_va:], "test"),
        },
    )

    cfg = TrainingPipelineConfig(
        model_training=ModelTrainingConfig(
            rf_n_estimators=20,
            xgb_n_estimators=20,
            calibration_cv=2,
            n_jobs=1,
            compare_calibration_methods=False,
        ),
        search=ModelSearchConfig(enabled=False),
        threshold=ThresholdOptimizationConfig(threshold_grid_step=0.05),
        evaluation=EvaluationConfig(run_decision_engine_eval=True),
        export=ArtifactExportConfig(
            output_root=str(tmp_path / "models" / "v2"),
            candidate_name="integration_cand",
            bundle_version="2.0.0-int-cand",
            verify_reload=True,
        ),
    )
    summary = TrainingPipeline(config=cfg).run_from_splits(splits)

    # Load directly with Martin's unmodified ModelManager & DetectionEngine
    loaded = ModelManager.load_bundle(summary.bundle_export.bundle_dir, verify_checksums=True)
    assert loaded.classes == CANONICAL_CLASSES
    assert isinstance(loaded.ood_stats, OODReferenceStats)

    baseline = LocalBaselineTracker(db_path=tmp_path / "baseline.db", min_warmup_flows=10)
    try:
        engine = DetectionEngine(model_manager=loaded, baseline_tracker=baseline, explain_mode="flagged_only")
        rows = [X[n_va + i].tolist() for i in range(6)] + [make_extreme_ood_flow().tolist()]
        metas = [FlowMetadata(flow_id=f"f-{i}", host_scope="test") for i in range(len(rows))]
        batch = ProcessedFlowBatch(records=metas, features=rows)
        report = engine.analyze_batch(batch)

        assert report.total_flows == len(rows)
        assert report.bundle_version == "2.0.0-int-cand"
        # Extreme OOD row must be UNKNOWN_OOD (never MALICIOUS!)
        assert report.results[-1].verdict is Verdict.UNKNOWN_OOD
        assert report.results[-1].decision_breakdown.passive_only is True
        for r in report.results:
            assert 0.0 <= r.calibrated_confidence <= 1.0
            assert 0.0 <= r.uncertainty_score <= 1.0
            assert len(r.model_outputs.weighted_multiclass_probs) == len(CANONICAL_CLASSES)
    finally:
        baseline.close()


def test_pipeline_strict_feature_parity_rejects_l4_and_accepts_l3(tmp_path: Path):
    """NetSentinelPipeline with strict_feature_parity=True refuses l4_payload_only bundles and loads l3_ip_total cleanly."""
    from detection import LocalBaselineTracker, NetSentinelPipeline
    from detection.schema import CANONICAL_BYTE_SEMANTICS

    df, y = generate_synthetic_flows(n_per_class=25, seed=77)
    X = validate_feature_dataframe(df)
    n = len(X)
    n_tr, n_va = int(0.7 * n), int(0.85 * n)

    def _export_with_bs(name: str, byte_semantics: str) -> Path:
        splits = PreparedDatasetSplits(
            source_dir=str(tmp_path),
            dataset_source=f"fixture_{name}",
            byte_semantics=byte_semantics,
            schema_version="2.0.0",
            schema_hash=CANONICAL_SCHEMA_HASH,
            X_train=X[:n_tr],
            y_train=y[:n_tr],
            X_val=X[n_tr:n_va],
            y_val=y[n_tr:n_va],
            X_test=X[n_va:],
            y_test=y[n_va:],
            manifest={"byte_semantics": byte_semantics},
            audits={
                "train": audit_feature_matrix(X[:n_tr], y[:n_tr], "train"),
                "val": audit_feature_matrix(X[n_tr:n_va], y[n_tr:n_va], "val"),
                "test": audit_feature_matrix(X[n_va:], y[n_va:], "test"),
            },
        )
        cfg = TrainingPipelineConfig(
            model_training=ModelTrainingConfig(
                rf_n_estimators=15,
                xgb_n_estimators=15,
                calibration_cv=2,
                n_jobs=1,
                compare_calibration_methods=False,
            ),
            search=ModelSearchConfig(enabled=False),
            threshold=ThresholdOptimizationConfig(threshold_grid_step=0.1),
            evaluation=EvaluationConfig(run_decision_engine_eval=False),
            export=ArtifactExportConfig(
                output_root=str(tmp_path / "bundles"),
                candidate_name=name,
                bundle_version=f"2.0.0-{name}",
                verify_reload=True,
            ),
        )
        summary = TrainingPipeline(config=cfg).run_from_splits(splits)
        return Path(summary.bundle_export.bundle_dir)

    l4_dir = _export_with_bs("l4_bundle", "l4_payload_only")
    l3_dir = _export_with_bs("l3_bundle", CANONICAL_BYTE_SEMANTICS)

    base_l4 = LocalBaselineTracker(db_path=tmp_path / "b_l4.db", min_warmup_flows=5)
    try:
        pipe_l4 = NetSentinelPipeline(
            baseline_tracker=base_l4,
            model_bundle_dir=l4_dir,
            strict_feature_parity=True,
        )
        assert pipe_l4.ml_available is False
        assert pipe_l4.model_load_error is not None
        assert "l3_ip_total" in pipe_l4.model_load_error
    finally:
        base_l4.close()

    base_l3 = LocalBaselineTracker(db_path=tmp_path / "b_l3.db", min_warmup_flows=5)
    try:
        pipe_l3 = NetSentinelPipeline(
            baseline_tracker=base_l3,
            model_bundle_dir=l3_dir,
            strict_feature_parity=True,
        )
        assert pipe_l3.ml_available is True
        assert pipe_l3.model_load_error is None
        assert pipe_l3.model_manager is not None
        assert pipe_l3.model_manager.byte_semantics == CANONICAL_BYTE_SEMANTICS

        from scapy.all import IP, TCP, Ether, wrpcap  # type: ignore[import-untyped]
        from data_pipeline.feature_engineering import extract_raw_flows_from_pcap

        pcap_path = tmp_path / "verify_aligned.pcap"
        p1 = Ether(src="aa:bb:cc:dd:ee:01", dst="00:11:22:33:44:55") / IP(src="192.168.1.50", dst="93.184.216.34") / TCP(sport=50000, dport=443, flags="S") / b"abc"
        p1.time = 1700002000.0
        wrpcap(str(pcap_path), [p1])
        flows = extract_raw_flows_from_pcap(pcap_path)
        out = pipe_l3.process_flows(flows)
        assert out.ml_available is True
        assert out.snapshot is not None
        assert out.snapshot.pipeline_health["feature_parity"]["parity_status"] == "l3_ip_total_aligned"
        assert not any("byte-semantics mismatch" in w.lower() for w in out.warnings)
    finally:
        base_l3.close()
