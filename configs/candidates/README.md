# Candidate Training Configurations (`configs/candidates/`)

These JSON files provide versioned `TrainingPipelineConfig` definitions loadable via `TrainingPipelineConfig.load_json()` and `python scripts/run_training.py --config ... <prepared_dir>`.

## Reconstruction Status

Because Ayush's original run config JSON files were not committed alongside `training/` before branch handover, all three files are explicitly labeled inside `_reconstruction_metadata` as **`reconstructed_from_reports_and_code_defaults`** based on:
- `AYUSH_MODEL_EVALUATION_REPORT.md`
- `AYUSH_OPTIMIZATION_REPORT.md`
- `AYUSH_FINAL_ML_HANDOVER.md`
- `training/config.py` dataclass defaults

### Documented Differences vs `training/config.py` Code Defaults
- `candidate_001`: `rf_n_estimators=100`, `rf_max_depth=16`, `rf_min_samples_leaf=4`, `rf_min_samples_split=8`, `xgb_n_estimators=150`, `xgb_learning_rate=0.08`, `compare_calibration_methods=false`, `calibration_method='sigmoid'`, `search.enabled=false`, `iso_max_samples=4096`.
- `candidate_002`: `rf_n_estimators=140`, `rf_max_depth=24`, `xgb_n_estimators=200`, `xgb_max_depth=7`, `xgb_learning_rate=0.08`, `search.max_candidates_per_model=3`, `search.min_improvement_delta=0.0005`, `threshold.objective='f_beta_with_max_fpr'`, `target_max_fpr=0.005`, `iso_max_samples=4096`.
- `candidate_003`: Shares `candidate_002` model/search/calibration configuration with `threshold.objective='recall_with_max_fpr'`, `target_max_fpr=0.002`.

**Reminder:** These configs do not eliminate the known CIC-IDS2017 / CSE-CIC-IDS2018 limitations (`BOTNET` test F1 = `0.0000`, 2018 binary F1 = `0.1121`, 2018 FPR = `24.06%`, `l4_payload_only` vs `l3_ip_total` live capture mismatch).
