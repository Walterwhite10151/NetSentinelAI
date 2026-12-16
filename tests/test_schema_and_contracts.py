"""Tests for canonical schema, validation helpers, and team integration contracts."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from detection.contracts import (
    BatchDetectionReport,
    CollectorProtocol,
    DashboardConsumerProtocol,
    DecisionPolicy,
    EvaluatorProtocol,
    FlowMetadata,
    PreprocessorProtocol,
    ProcessedFlowBatch,
    RawNetworkFlow,
)
from detection.schema import (
    CANONICAL_CLASSES,
    CANONICAL_FEATURE_NAMES,
    CANONICAL_SCHEMA_HASH,
    SCHEMA_VERSION,
    RecommendedAction,
    SchemaValidationError,
    validate_feature_dataframe,
    validate_feature_matrix,
    verify_schema_compatibility,
)
from tests.helpers.synthetic_data import generate_synthetic_flows


def test_canonical_schema_integrity():
    assert SCHEMA_VERSION == "2.0.0"
    assert len(CANONICAL_FEATURE_NAMES) == 28
    assert len(set(CANONICAL_FEATURE_NAMES)) == 28
    assert len(CANONICAL_CLASSES) == 6
    assert CANONICAL_CLASSES[0] == "NORMAL"
    verify_schema_compatibility(SCHEMA_VERSION, CANONICAL_SCHEMA_HASH)


def test_schema_validation_rejects_bad_inputs():
    df, _ = generate_synthetic_flows(n_per_class=5, seed=1)
    X_ok = validate_feature_dataframe(df)
    assert X_ok.shape == (30, 28)
    assert X_ok.dtype == np.float64

    # Missing column
    with pytest.raises(SchemaValidationError, match="missing canonical columns"):
        validate_feature_dataframe(df.drop(columns=["syn_flag_ratio"]))

    # NaN injection
    df_nan = df.copy()
    df_nan.loc[0, "flow_bytes_per_sec"] = np.nan
    with pytest.raises(SchemaValidationError, match="Non-finite"):
        validate_feature_dataframe(df_nan)

    # Physical bounds violation (ratio > 1.0)
    X_bad_ratio = X_ok.copy()
    X_bad_ratio[0, CANONICAL_FEATURE_NAMES.index("syn_flag_ratio")] = 1.5
    with pytest.raises(SchemaValidationError, match="physical schema bounds"):
        validate_feature_matrix(X_bad_ratio, check_bounds=True)

    # Discrete dst_port_bucket violation
    X_bad_bucket = X_ok.copy()
    X_bad_bucket[0, CANONICAL_FEATURE_NAMES.index("dst_port_bucket")] = 1.5
    with pytest.raises(SchemaValidationError, match="dst_port_bucket"):
        validate_feature_matrix(X_bad_bucket, check_bounds=True)

    # Non-binary protocol flag violation
    X_bad_flag = X_ok.copy()
    X_bad_flag[0, CANONICAL_FEATURE_NAMES.index("is_tcp")] = 0.5
    with pytest.raises(SchemaValidationError, match="must be binary"):
        validate_feature_matrix(X_bad_flag, check_bounds=True)

    # Mutually exclusive protocol flags violation (is_tcp=1 and is_udp=1)
    X_mutual_exc = X_ok.copy()
    X_mutual_exc[0, CANONICAL_FEATURE_NAMES.index("is_tcp")] = 1.0
    X_mutual_exc[0, CANONICAL_FEATURE_NAMES.index("is_udp")] = 1.0
    with pytest.raises(SchemaValidationError, match="Mutually exclusive protocol flags"):
        validate_feature_matrix(X_mutual_exc, check_bounds=True)


def test_decision_policy_validation_and_passive_actions():
    policy = DecisionPolicy(rf_binary_weight=0.3, xgb_binary_weight=0.7)
    w_rf, w_xgb = policy.normalized_binary_weights
    assert pytest.approx(w_rf) == 0.3
    assert pytest.approx(w_xgb) == 0.7

    with pytest.raises(ValueError):
        DecisionPolicy(rf_binary_weight=0.0, xgb_binary_weight=0.0)

    with pytest.raises(ValueError):
        DecisionPolicy(review_threshold=0.75, attack_threshold=0.65)

    # Verify strictly passive recommended actions (no blocking/firewall actions)
    action_values = {a.value for a in RecommendedAction}
    assert action_values == {"LOG_ONLY", "MONITOR", "ANALYST_REVIEW", "HIGH_PRIORITY_ALERT"}


def test_processed_flow_batch_alignment_and_protocols():
    raw = RawNetworkFlow(
        flow_id="f-1",
        src_ip="192.168.1.10",
        dst_ip="93.184.216.34",
        src_port=54321,
        dst_port=443,
        protocol="TCP",
        flow_duration_ms=100.0,
        total_fwd_packets=5,
        total_bwd_packets=5,
        total_fwd_bytes=500,
        total_bwd_bytes=1200,
        fwd_pkt_len_mean=100.0,
        bwd_pkt_len_mean=240.0,
        flow_iat_mean_ms=10.0,
    )
    assert raw.protocol == "TCP"

    meta = FlowMetadata(flow_id="f-1", src_ip="192.168.1.10", dst_ip="93.184.216.34")
    batch = ProcessedFlowBatch(records=[meta], features=[[0.0] * 28])
    assert len(batch.records) == 1

    with pytest.raises(ValueError):
        ProcessedFlowBatch(records=[meta], features=[[0.0] * 10])

    # Protocol conformance check using minimal mock adapters
    class DummyCollector:
        def collect_batch(self, max_flows: int = 100, timeout_sec: float = 5.0):
            return [raw]

    class DummyPreprocessor:
        def transform(self, flows):
            return batch

    class DummyEvaluator:
        def optimize_policy(self, bundle_dir: str, validation_dataset_path: str) -> DecisionPolicy:
            return DecisionPolicy()

    class DummyConsumer:
        def publish_report(self, report: BatchDetectionReport) -> None:
            return None

    assert isinstance(DummyCollector(), CollectorProtocol)
    assert isinstance(DummyPreprocessor(), PreprocessorProtocol)
    assert isinstance(DummyEvaluator(), EvaluatorProtocol)
    assert isinstance(DummyConsumer(), DashboardConsumerProtocol)
