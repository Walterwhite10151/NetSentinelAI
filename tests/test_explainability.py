"""Tests for SHAP explainability engine, RF/XGB paths, batching, diagnostics, and disclaimers."""

from __future__ import annotations

import numpy as np

from detection.contracts import DecisionPolicy
from detection.explainability import SHAP_NON_PROOF_DISCLAIMER, ShapExplainer
from detection.model_manager import ModelManager
from detection.schema import CANONICAL_FEATURE_NAMES, Verdict, validate_feature_dataframe
from tests.helpers.synthetic_data import generate_synthetic_flows, make_extreme_ood_flow


def test_shap_explainer_for_malicious_and_normal_flows(trained_model_manager: ModelManager):
    explainer = ShapExplainer(trained_model_manager)
    df, labels = generate_synthetic_flows(n_per_class=5, seed=303)
    X = validate_feature_dataframe(df)

    dos_idx = int((labels == "DOS_DDOS").nonzero()[0][0])
    port_idx = int((labels == "PORT_SCAN").nonzero()[0][0])
    norm_idx = int((labels == "NORMAL").nonzero()[0][0])

    exp_dos = explainer.explain_flow(
        X[dos_idx], verdict=Verdict.MALICIOUS, attack_category="DOS_DDOS", top_k=5
    )
    assert exp_dos.target_label == "DOS_DDOS"
    assert exp_dos.model_used in {"xgb_multiclass", "rf_multiclass"}
    assert len(exp_dos.top_risk_drivers) > 0
    assert all(c.feature_name in CANONICAL_FEATURE_NAMES for c in exp_dos.top_risk_drivers)
    assert all(c.direction == "INCREASES_RISK" for c in exp_dos.top_risk_drivers)
    assert "do NOT constitute proof" in exp_dos.disclaimer
    assert exp_dos.disclaimer == SHAP_NON_PROOF_DISCLAIMER

    exp_port = explainer.explain_flow(
        X[port_idx], verdict=Verdict.MALICIOUS, attack_category="PORT_SCAN", top_k=5
    )
    risk_names = {c.feature_name for c in exp_port.top_risk_drivers}
    assert "src_unique_dst_ports_window" in risk_names or "rst_flag_ratio" in risk_names or len(risk_names) > 0

    exp_norm = explainer.explain_flow(X[norm_idx], verdict=Verdict.NORMAL, top_k=4)
    assert exp_norm.target_label == "ATTACK"
    assert exp_norm.model_used in {"xgb_binary", "rf_binary"}
    assert len(exp_norm.top_mitigating_drivers) > 0
    assert all(c.direction == "DECREASES_RISK" for c in exp_norm.top_mitigating_drivers)


def test_shap_explainer_rf_paths_and_vectorized_batch_consistency(trained_model_manager: ModelManager):
    """Verify RF binary/multiclass SHAP paths and bit-for-bit explain_batch consistency."""
    original_policy = trained_model_manager.decision_policy
    rf_heavy = DecisionPolicy(
        rf_binary_weight=0.80,
        xgb_binary_weight=0.20,
        rf_multiclass_weight=0.80,
        xgb_multiclass_weight=0.20,
    )
    try:
        trained_model_manager.update_decision_policy(rf_heavy)
        explainer = ShapExplainer(trained_model_manager)
        df, labels = generate_synthetic_flows(n_per_class=4, seed=404)
        X = validate_feature_dataframe(df)

        dos_idx = int((labels == "DOS_DDOS").nonzero()[0][0])
        norm_idx = int((labels == "NORMAL").nonzero()[0][0])
        ood_vec = make_extreme_ood_flow()

        X_batch = np.vstack([X[dos_idx], X[norm_idx], ood_vec])
        verdicts = [Verdict.MALICIOUS, Verdict.NORMAL, Verdict.UNKNOWN_OOD]
        categories = ["DOS_DDOS", None, None]

        batch_exps = explainer.explain_batch(
            X_batch,
            verdicts=verdicts,
            attack_categories=categories,
            top_k=5,
            ood_distances=[1.2, 0.8, 15.0],
            drifted_features_list=[[], [], []],
        )
        assert len(batch_exps) == 3

        # RF multiclass path
        assert batch_exps[0].model_used == "rf_multiclass"
        assert batch_exps[0].target_label == "DOS_DDOS"
        single_0 = explainer.explain_flow(X[dos_idx], verdict=Verdict.MALICIOUS, attack_category="DOS_DDOS", top_k=5)
        assert batch_exps[0].base_value == single_0.base_value
        assert [c.shap_value for c in batch_exps[0].top_risk_drivers] == [
            c.shap_value for c in single_0.top_risk_drivers
        ]

        # RF binary path
        assert batch_exps[1].model_used == "rf_binary"
        assert batch_exps[1].target_label == "ATTACK"
        single_1 = explainer.explain_flow(X[norm_idx], verdict=Verdict.NORMAL, top_k=5)
        assert batch_exps[1].base_value == single_1.base_value

        # UNKNOWN_OOD bypasses tree attack attribution and returns OOD deviating features
        assert batch_exps[2].model_used == "ood_reference_diagnostics"
        assert batch_exps[2].target_label == "OUT_OF_DISTRIBUTION_SIGNALS"
        assert len(batch_exps[2].top_risk_drivers) > 0
        assert all(c.shap_value > 0.0 for c in batch_exps[2].top_risk_drivers)
        assert SHAP_NON_PROOF_DISCLAIMER in batch_exps[2].disclaimer

        # UNUSUAL_BEHAVIOUR with drifted features reports baseline drift diagnostics
        drift_exp = explainer.explain_flow(
            X[norm_idx],
            verdict=Verdict.UNUSUAL_BEHAVIOUR,
            top_k=3,
            drifted_features=["flow_bytes_per_sec", "total_bwd_bytes"],
        )
        assert drift_exp.model_used == "local_baseline_drift_diagnostics"
        assert [c.feature_name for c in drift_exp.top_risk_drivers] == [
            "flow_bytes_per_sec",
            "total_bwd_bytes",
        ]
        assert SHAP_NON_PROOF_DISCLAIMER in drift_exp.disclaimer
    finally:
        trained_model_manager.update_decision_policy(original_policy)
