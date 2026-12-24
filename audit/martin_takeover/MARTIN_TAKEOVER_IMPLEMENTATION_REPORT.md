# NETSENTINEL AI 2.0 — Martin Takeover Implementation Report

**Branch:** `feature/martin-ml-integration-fixes`  
**Base Commit (Ayush Audited Commit):** `9709bd9637f8a9bb31579fe507e197fd9137a293` (`origin/feature/ayush-model-training`)  
**Main Baseline (Untouched):** `7095b0f71714832cfb02b795c801f24abb4d3158` (`main` / `origin/main`)  
**Schema Preservation:** `SCHEMA_VERSION = "2.0.0"`, `CANONICAL_SCHEMA_HASH = 6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a` (28 features, 6 canonical classes, strictly unchanged).

---

## 1. Executive Summary

Martin's takeover branch (`feature/martin-ml-integration-fixes`) resolves the Python packaging gap, rare-class calibration fragility, dataset preparation reproducibility gap, candidate configuration tracking gap, and per-device behavioural baseline architecture requirements identified in the prior audit of `feature/ayush-model-training` (`audit/ayush_branch_review/`), while preserving NetSentinel AI's passive-only design and leaving every model limitation visible.

| Workstream | Status | Key Outcome |
|---|---|---|
| **Task A — Package Discovery** | Completed (with env note) | Updated `pyproject.toml` to include `training*`; installed `setuptools` + editable package; verified imports from outside repo root and CLI entrypoints (`scapy` missing in `.venv`, reported in `pip check`). |
| **Task B — Calibration Fix** | Completed & Verified | Fixed `compute_safe_cv_folds()`, `fit_calibrated_classifier()`, and `evaluate_calibration_methods()` to never force `cv=2` when `min_support < 2` or single-class; explicit `is_calibrated=False` fallback metadata + 7 calibration tests passing. |
| **Task C — Reproducible Dataset Prep** | Completed (Synthetic Verified; Real Data Absent) | Implemented `training/dataset_preparer.py` + `scripts/prepare_training_dataset.py` covering deterministic chunked ingestion, canonical 28-feature reconstruction, `UNKNOWN` OOD isolation (`unknown_ood.npz`), contradictory & exact deduplication, `within_file_class_chronological_with_embargo`, and zero-leakage gate. Real CIC-IDS2017 CSVs absent locally. |
| **Task D — Candidate Configs** | Completed & Verified | Created `configs/candidates/candidate_001.json`, `candidate_002.json`, `candidate_003.json` with explicit `_reconstruction_metadata` documenting report-verified vs code-default fields; verified via `TrainingPipelineConfig.load_json()` and `scripts/run_training.py` CLI parser. |
| **Task E — Device Baseline Architecture** | Completed & Verified | Extended `RawNetworkFlow`, `FlowMetadata`, `BaselineAssessment`, `FeatureEngineer`, `LocalBaselineTracker`, and `DetectionEngine` with stable device scoping (`device_id`/`src_mac`/DHCP alias rebinding), bounded `max_tracked_scopes` eviction, age tracking, `one_off`/`repeated`/`sudden_shift` classification, and all 12 test scenarios. |
| **Task F — Model Limitations Preserved** | Enforced | `BOTNET` F1 = `0.0000`, 2018 binary F1 = `0.1121` (FPR = `24.06%`), Feature 28 PSI = `11.54`, `l4_payload_only` vs `l3_ip_total` mismatch, and `NOT VERIFIED` live PCAP parity remain explicitly documented and unmasked. |

---

## 2. Modified & Added Files Inventory

### Modified Files
- [pyproject.toml](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/pyproject.toml) — Added `"training*"` to `[tool.setuptools.packages.find].include`.
- [training/calibration.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/training/calibration.py) — Safe class-count/dimension validation, uncalibrated fallback provenance (`CalibrationResult.is_calibrated`, `calibration_applied`, `fallback_used`, `fallback_reason`), safe single-class probability extraction.
- [detection/contracts.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/detection/contracts.py) — Optional `device_id` & `src_mac` fields on `RawNetworkFlow` & `FlowMetadata`; baseline age, timestamps, `anomaly_pattern`, `recent_anomaly_count`, and `identity_source` on `BaselineAssessment`.
- [detection/local_baseline.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/detection/local_baseline.py) — `device_aliases` & `device_anomaly_events` SQLite tables, `resolve_scope_for_metadata()`, `register_device_alias()`, `rebind_device_ip()`, `_evict_if_over_capacity_locked()`, `list_scopes()`, `get_scope_summary()`, one-off/repeated/sudden-shift separation.
- [detection/detection_engine.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/detection/detection_engine.py) — Device scope resolution via `baseline_tracker.resolve_scope_for_metadata(meta)` during `analyze_batch()`.
- [data_pipeline/feature_engineering.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/data_pipeline/feature_engineering.py) — Forwarding `device_id` / `src_mac` into `FlowMetadata` and deriving `device:`/`mac:` partition keys when provided while preserving `interface_name` fallback.
- [tests/test_calibration.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/tests/test_calibration.py) — Added tests for balanced, imbalanced (`>=2`), single-sample minority, single-class, empty/mismatched inputs, unhidden estimator errors, sigmoid+isotonic (`train >= 500`), and fallback metadata.

### Added Files
- [training/dataset_preparer.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/training/dataset_preparer.py)
- [scripts/prepare_training_dataset.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/scripts/prepare_training_dataset.py)
- [configs/candidates/candidate_001.json](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/configs/candidates/candidate_001.json)
- [configs/candidates/candidate_002.json](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/configs/candidates/candidate_002.json)
- [configs/candidates/candidate_003.json](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/configs/candidates/candidate_003.json)
- [configs/candidates/README.md](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/configs/candidates/README.md)
- [tests/test_dataset_preparation.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/tests/test_dataset_preparation.py)
- [tests/test_candidate_configs.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/tests/test_candidate_configs.py)
- [tests/test_device_baseline.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/tests/test_device_baseline.py)
- `audit/martin_takeover/` (6 takeover reports).

---

## 3. Passive-Only & Scope Compliance

- No active traffic blocking, packet dropping, firewall mutation, or kernel filtering was added (`passive_only=True` preserved end-to-end).
- Zero model binaries (`*.joblib`), datasets (`*.csv`, `*.npz`), PCAP captures (`*.pcap`), SQLite runtime DBs, or credentials were committed or tracked.
- Pre-existing untracked prior audit directory `audit/ayush_branch_review/` was preserved untouched.
