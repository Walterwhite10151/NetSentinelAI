"""Tests for versioned candidate configuration files and TrainingPipelineConfig CLI loading (Task D)."""

from __future__ import annotations

from pathlib import Path

from scripts.run_training import build_parser
from training.config import TrainingPipelineConfig

CANDIDATES_DIR = Path(__file__).resolve().parent.parent / "configs" / "candidates"


def test_candidate_configs_load_via_training_pipeline_config_and_cli_parser():
    expected = {
        "candidate_001.json": ("candidate_001", "2.0.0-cic2017-baseline-001", "recall_with_max_fpr", 0.02, False, False),
        "candidate_002.json": ("candidate_002", "2.0.0-cic2017-opt-002", "f_beta_with_max_fpr", 0.005, True, True),
        "candidate_003.json": ("candidate_003", "2.0.0-cic2017-opt-003", "recall_with_max_fpr", 0.002, True, True),
    }

    for filename, (name, version, obj, max_fpr, search_en, cmp_cal) in expected.items():
        cfg_path = CANDIDATES_DIR / filename
        assert cfg_path.is_file(), f"Missing candidate config: {cfg_path}"

        cfg = TrainingPipelineConfig.load_json(cfg_path)
        assert cfg.export.candidate_name == name
        assert cfg.export.bundle_version == version
        assert cfg.threshold.objective == obj
        assert cfg.threshold.target_max_fpr == max_fpr
        assert cfg.search.enabled is search_en
        assert cfg.model_training.compare_calibration_methods is cmp_cal

        # Verify scripts/run_training.py CLI parser accepts --config pointing to each candidate file
        args = build_parser().parse_args(["--config", str(cfg_path), "prepared/cic2017_v1"])
        assert args.config == str(cfg_path)
        loaded_from_cli_arg = TrainingPipelineConfig.load_json(args.config)
        assert loaded_from_cli_arg.export.bundle_version == version
