"""Round 3 release tooling tests: default_config.json, init_db, verify_bundles, and demo_release_workflow."""

from __future__ import annotations

import json
from pathlib import Path

from detection.contracts import ModelValidationMetrics
from detection.model_manager import ModelManager
from detection.schema import CANONICAL_BYTE_SEMANTICS, SCHEMA_VERSION, build_canonical_feature_definition
from scripts.demo_release_workflow import run_demo
from scripts.init_db import main as init_db_main
from scripts.verify_bundles import main as verify_bundles_main


def test_default_config_schema_and_policy_keys():
    cfg_path = Path("configs/default_config.json")
    assert cfg_path.is_file()
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert cfg["schema_version"] == SCHEMA_VERSION
    assert cfg["byte_semantics"] == CANONICAL_BYTE_SEMANTICS
    assert cfg["passive_only"] is True
    assert cfg["deployment"]["supported_modes"] == ["endpoint", "network_sensor"]
    assert cfg["model_selection"]["require_l3_byte_parity"] is True


def test_init_db_and_verify_bundles_cli(trained_model_manager: ModelManager, tmp_path: Path, capsys):
    base_db = tmp_path / "base.db"
    inc_db = tmp_path / "inc.db"
    rc_db = init_db_main(["--baseline-db", str(base_db), "--incident-db", str(inc_db)])
    assert rc_db == 0
    out_db = json.loads(capsys.readouterr().out)
    assert out_db["ok"] is True

    models_root = tmp_path / "models_v2"
    orig_bs = trained_model_manager.byte_semantics
    orig_fd = dict(trained_model_manager.feature_definition)
    orig_tp = dict(trained_model_manager.training_provenance)
    orig_vm = dict(trained_model_manager.validation_metrics)
    try:
        trained_model_manager.byte_semantics = CANONICAL_BYTE_SEMANTICS
        trained_model_manager.feature_definition = build_canonical_feature_definition(
            byte_semantics=CANONICAL_BYTE_SEMANTICS,
            feature_source="packaging_test",
        )
        trained_model_manager.training_provenance = {**orig_tp, "dataset_source": "packaging_test"}
        trained_model_manager.validation_metrics = {
            "xgb_binary": ModelValidationMetrics(
                model_name="xgb_binary",
                pr_auc=0.99,
                roc_auc=0.99,
                f1_macro=0.99,
                brier_score=0.01,
                expected_calibration_error=0.01,
            )
        }
        trained_model_manager.save_bundle(models_root / "cand_pkg_ok")
    finally:
        trained_model_manager.byte_semantics = orig_bs
        trained_model_manager.feature_definition = orig_fd
        trained_model_manager.training_provenance = orig_tp
        trained_model_manager.validation_metrics = orig_vm

    rc_vb = verify_bundles_main(["--models-root", str(models_root), "--deployment-mode", "endpoint"])
    assert rc_vb == 0
    out_vb = json.loads(capsys.readouterr().out)
    assert out_vb["discovered_count"] == 1
    assert out_vb["bundles"][0]["loaded_ok"] is True
    assert out_vb["selection_decision"]["selected_profile_id"] == "cand_pkg_ok"


def test_demo_release_workflow_end_to_end():
    summary = run_demo(models_root=None, deployment_mode="endpoint")
    assert summary["passive_only"] is True
    assert summary["ml_available"] is True
    assert summary["devices_retained_after_restart"] >= 1
    assert summary["incidents_retained_after_restart"] >= 1
