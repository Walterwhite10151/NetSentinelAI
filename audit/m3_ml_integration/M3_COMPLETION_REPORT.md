# NetSentinel AI 2.0 — M3: ML Artifact Recovery, Retraining & Feature Parity Report

**Repository:** `Walterwhite10151/NetSentinelAI`  
**Branch:** `feature/martin-ml-integration`  
**Baseline Branch:** `fix/integration-remediation` (`ab42680b02269c8910cdc0c4920047c57bc664b6`)  
**Main Branch:** `main` (`7095b0f71714832cfb02b795c801f24abb4d3158` — untouched, no merge, no PR)  
**Environment:** Windows (`win32`), Python `3.14.5` (`.venv`), `pytest 9.2.0`, `scapy` installed  
**Canonical Schema:** `v2.0.0` (`CANONICAL_SCHEMA_HASH = 6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`, 28 features, 6 classes, `CANONICAL_BYTE_SEMANTICS = "l3_ip_total"`)

---

## 1. Starting and Ending Commit SHAs

- **Starting Baseline Commit SHA (`fix/integration-remediation`):** `ab42680b02269c8910cdc0c4920047c57bc664b6`
- **Verified Ancestor / Reference Branches (preserved untouched):**
  - `main`: `7095b0f71714832cfb02b795c801f24abb4d3158`
  - `origin/fix/integration-remediation`: `ab42680b02269c8910cdc0c4920047c57bc664b6`
  - `feature/martin-baseline-audit-fixes`: `fc6451ceb1382dcaea4427b3dda7eb2c687e245e`
  - `feature/martin-ml-integration-fixes`: `aec868ecb91bd0c34aa45333831080053ca3c7c3`
- **M3 Code & Test Commit SHA:** `6815f30faa4a3718079b61110ce9175ff034ca00`
- **Report Commit SHA:** Committed immediately atop `6815f30faa4a3718079b61110ce9175ff034ca00` on `feature/martin-ml-integration` (pushed and verified via `git ls-remote origin feature/martin-ml-integration`).

---

## 2. Branch and Remote Verification

- Created `feature/martin-ml-integration` directly from `fix/integration-remediation` (`ab42680b02269c8910cdc0c4920047c57bc664b6`) after running `git fetch --all --prune`.
- Preserved `main` (`7095b0f71714832cfb02b795c801f24abb4d3158`), `fix/integration-remediation`, and all existing remote/local branches without reset, rebase, or merge.
- Preserved pre-existing untracked local audit directories (`audit/ayush_branch_review/`, `audit/independent_takeover_review/`, `audit/second_independent_review/`).
- No pull request was created.

---

## 3. Artifact Recovery Findings

- **Status:** **`NOT RESOLVED`** (for binary model artifacts — genuine artifacts do not exist locally or in Git).
- **Repository & Git Object Search:**
  - `git rev-list --objects --all` confirmed only JSON candidate hyperparameter configurations (`configs/candidates/candidate_001.json`, `candidate_002.json`, `candidate_003.json`) are stored in Git history. No `.joblib`, `.pkl`, `.ubj`, `.npz`, `.pcap`, or `.csv` dataset/model files exist in any branch or commit.
  - `.gitignore` excludes `models/*/`, `prepared/`, `datasets/`, `*.npz`, `*.joblib`, `*.pcap`, and raw CSVs.
- **Local Filesystem Search:**
  - Inspected workspace root (`Test-Path "models"` returned `False`; zero `.joblib`/`.pkl`/`.npz`/`.pcap`/`.csv` files outside `.venv`) and parent/user directories (`C:\Users\rakes\OneDrive\Desktop\Projects & Researchs`, `C:\Users\rakes\Downloads`, `C:\Users\rakes`).
  - As documented in `AYUSH_CANDIDATE_003_BENCHMARK_REPORT.md` and `AYUSH_LIVE_PIPELINE_COMPATIBILITY_REPORT.md`, Ayush's `models/v2/candidate_003` (`43.71 MB`) and `prepared/cic2017_v1` were generated on an external Apple Silicon macOS machine and were not checked into the repository or copied to this Windows workstation.
  - A sibling folder (`ML Project`) contains only legacy NetSentinel v1.0 UNSW-NB15 10-class / 165-feature files (`UNSW_NB15_training-set.csv`, `UNSW_NB15_testing-set.csv`), which lack 12 of the 28 canonical v2.0 features and do not match the canonical 6-class taxonomy.
  - CIC-IDS2017 and CSE-CIC-IDS2018 CSV/PCAP datasets are absent on this machine.

---

## 4. Actual Trained Model Availability

- **Actual Trained v2.0 Model Bundles Available Locally:** **None** (`models/v2/candidate_001..003` absent).
- **Real-Model Runtime Validation Status:** **`NOT VERIFIED`**
- **Policy Followed:** Did not fabricate model weights, datasets, or metrics, and did not treat synthetic unit-test bundles as proof of real CIC-IDS2017/2018 model accuracy.

---

## 5. Feature Parity Resolution

- **Status:** **`RESOLVED`** (Canonical contract, strict mismatch rejection, PCAP-to-training `l3_ip_total` preparation path, and live/training equivalence verified; re-training CIC models on PCAPs remains blocked on missing raw PCAP datasets).
- **Root Cause & Technical Truth Established:**
  - `detection/schema.py` and the live collector (`agent/platform_adapter.py`, `agent/flow_aggregator.py`, `data_pipeline/feature_engineering.py`) measure **L3 IP total bytes** (`CANONICAL_BYTE_SEMANTICS = "l3_ip_total"` = IP header + L4 transport header + L4 payload).
  - CIC-IDS2017 / CSE-CIC-IDS2018 offline CSVs only export **L4 payload bytes** (`byte_semantics = "l4_payload_only"`) across the 8 byte/rate/length features and do not include per-packet IP+L4 header lengths (`IHL`, TCP options, TCP/UDP packet counts vs mixed packets) needed to reconstruct exact `l3_ip_total` from CSVs without fabricating header bytes.
- **Changes Implemented to Guarantee Canonical Live/Training Parity:**
  1. **Canonical Feature Definition & Compatibility Contract (`detection/schema.py`, `data_pipeline/_schema_bridge.py`, `detection/__init__.py`):**
     - Defined `CANONICAL_BYTE_SEMANTICS = "l3_ip_total"`, `SUPPORTED_BYTE_SEMANTICS`, `FeatureCompatibilityError(SchemaValidationError)`, `build_canonical_feature_definition()`, and `verify_feature_definition_compatibility()`.
     - Recorded explicit `byte_semantics`, `byte_definition`, `window_definition`, `scaling_strategy`, `feature_source`, `schema_version`, `schema_hash`, and `feature_names` provenance in dataset manifests and model manifests.
  2. **Blocked Silent Mixing (`data_pipeline/ingestion.py`):**
     - Updated `CSVIngestionEngine.ingest()` to raise `ValueError` if files in one ingest call have incompatible `byte_semantics` (verified by `test_ingestion_refuses_to_mix_l3_and_l4_byte_semantics`).
  3. **Canonical L3 Training Dataset Preparation via PCAP / `RawNetworkFlow` (`training/dataset_preparer.py`, `training/config.py`):**
     - Added `require_l3_byte_parity: bool = False` to `DatasetPreparationConfig` and `TrainingPipelineConfig`.
     - Added `ReproducibleDatasetPreparer.prepare_from_flows()` and `ReproducibleDatasetPreparer.prepare_from_pcap()` using `extract_raw_flows_from_pcap()` (which runs `agent.flow_aggregator.FlowAggregator`) + `FeatureEngineer.transform_raw_flows()`, guaranteeing identical `l3_ip_total` feature calculation across live capture and offline training (`dataset_profile="pcap_replay"`, `byte_semantics="l3_ip_total"`).
     - Enforced `FeatureCompatibilityError` in `ReproducibleDatasetPreparer.prepare()` and `TrainingPipeline.run_from_splits()` whenever `require_l3_byte_parity=True` and input splits use non-L3 semantics (`l4_payload_only`).
     - Added `"feature_definition"` to `dataset_manifest.json`.
  4. **Bundle Manifest & Runtime Strict Parity Guard (`detection/contracts.py`, `detection/model_manager.py`, `detection/pipeline.py`, `training/artifact_exporter.py`):**
     - Added `byte_semantics` and `feature_definition` fields to `ModelBundleMetadata`, `ModelManager`, `save_bundle()` (`manifest.json`), and `verify_exported_bundle()`.
     - Updated `ModelManager.load_bundle()` and `load_preferred_bundle()` with `expected_byte_semantics` and `strict_feature_parity: bool = False` parameters raising `FeatureCompatibilityError` on mismatch or internal manifest/feature-definition inconsistency.
     - Updated `NetSentinelPipeline(..., strict_feature_parity: bool = False)` so live deployments requiring strict L3 parity reject `l4_payload_only` bundles safely with `ml_available=False`, surface clear mismatch errors in `model_load_error` / warnings, and degrade safely to passive local-baseline-only monitoring.
  5. **Feature 28 (`src_unique_dst_ports_window`):**
     - Verified live `FlowAggregator` / `WindowAggregator` computes Feature 28 strictly from observed forward TCP/UDP `src_ip`, `dst_port`, and packet timestamps; `FeatureEngineer.transform_dataset_frame()` reconstructs it only on rows with valid `(src_ip, dst_port, timestamp/timestamp_utc)` and preserves `NaN` / `unsupported` rather than fabricating constant `1.0`.

---

## 6. Training Methodology

- **Training Infrastructure Status:** **`RESOLVED`** (leakage-free preparation, PCAP L3 prep, chronological within-file/within-class embargo split, train-only preprocessing/OOD fitting, balanced class weights/calibration, validation-only threshold sweep, and bundle export).
- **Offline Real-Dataset Retraining Status:** **`NOT RESOLVED`** (raw CIC-IDS2017 / CSE-CIC-IDS2018 CSV and PCAP files are absent from this host, so offline retraining on real CIC benchmarks could not be run).
- When `prepare_from_pcap()` or `prepare_from_flows()` is executed on labeled PCAP datasets with `DatasetPreparationConfig(require_l3_byte_parity=True)` and `TrainingPipelineConfig(require_l3_byte_parity=True)`, the pipeline trains on exact `l3_ip_total` features matching live collection without train/val/test leakage.

---

## 7. Evaluation Results

- **Offline Benchmark Re-Evaluation Status:** **`NOT RESOLVED`** (blocked on missing CIC-IDS2017 / CSE-CIC-IDS2018 datasets and missing trained `models/v2/candidate_001..003` artifacts).
- **Previously Recorded Benchmark Limitations (verified unchanged in repo code/reports; not re-run locally):**
  - CIC-IDS2017 `BOTNET`: `F1 = 0.0000` (`test` support existed for later intra-day keepalive beacons vs active C2 exchanges in earlier `train` hours under single-day chronological split; reported `BOTNET` recall `0/200` on test in `AYUSH_CANDIDATE_003_BENCHMARK_REPORT.md`).
  - CSE-CIC-IDS2018 cross-dataset evaluation: Binary ensemble `F1 = 0.1121`, `FPR ≈ 24.06%`, Feature 28 (`src_unique_dst_ports_window`) unsupported because `Src IP` was stripped in 2018 ML CSVs (`imputed 1.0` caused severe covariate shift), and `PORT_SCAN` / `WEB_ATTACK` absent from the evaluated 3-day subset.
- **No synthetic test metrics are presented as real dataset evaluation performance.**

---

## 8. Model Bundle Contents

When exported via `training/training_pipeline.py` -> `training/artifact_exporter.py` -> `ModelManager.save_bundle()`, each v2 bundle writes and SHA-256 verifies:
- Core ML artifacts (`ModelManager.ARTIFACT_FILES`):
  - `rf_binary.joblib` (calibrated RF binary classifier)
  - `xgb_binary.joblib` (calibrated XGBoost binary classifier)
  - `rf_multiclass.joblib` (calibrated RF 6-class classifier)
  - `xgb_multiclass.joblib` (calibrated XGBoost 6-class classifier)
  - `isolation_forest.joblib` (`NORMAL`-only anomaly detector)
  - `ood_reference.json` (Mahalanobis class-conditional OOD statistics)
  - `decision_policy.json` (thresholds & fusion weights)
  - `manifest.json` (`schema_version="2.0.0"`, `schema_hash`, `classes`, `feature_names` x28, `byte_semantics`, `feature_definition`, `calibration_status`, `dataset_provenance`, `validation_metrics`, `known_limitations`, `sha256_checksums`)
- Companion reports:
  - `preprocessing_metadata.json` (checksum-verified `FlowPreprocessor`)
  - `training_metadata.json`, `evaluation_report.json`, `calibration_report.json`, `threshold_sweep.json`, `ood_reference_metadata.json`, `run_summary.json`

---

## 9. ModelManager Integration Results

- **Bundle Export, Reload & Parity Enforcement (`RESOLVED` on synthetic + PCAP-prepared bundles; `NOT VERIFIED` on absent real CIC bundles):**
  - `verify_exported_bundle()` reloads through `ModelManager.load_bundle(verify_checksums=True)` and validates `schema_version == "2.0.0"`, `CANONICAL_SCHEMA_HASH`, exact 6-class tuple `('NORMAL', 'DOS_DDOS', 'PORT_SCAN', 'BRUTE_FORCE', 'BOTNET', 'WEB_ATTACK')`, exact `byte_semantics` + `feature_definition` consistency, and prediction numerical parity (`atol=1e-6`).
  - `ModelManager.load_bundle(..., strict_feature_parity=True)` and `load_bundle(..., expected_byte_semantics="l3_ip_total")` reject `l4_payload_only` bundles with `FeatureCompatibilityError`.
  - `NetSentinelPipeline(..., strict_feature_parity=True)` rejects `l4_payload_only` bundles gracefully (`ml_available=False`, preserves passive baseline-only fallback) and accepts `l3_ip_total` PCAP-prepared bundles cleanly with `pipeline_health["feature_parity"]["parity_status"] == "l3_ip_total_aligned"` and zero byte-mismatch warnings.

---

## 10. Tests Executed and Exact Results

All checks below ran **after final code and test edits**:

1. **Focused M3 Verification Suite (Synthetic + PCAP Replay Parity):**
   - Command: `.\.venv\Scripts\pytest.exe tests\test_feature_engineering.py tests\test_preprocessing.py tests\test_ingestion.py tests\test_dataset_preparation.py tests\test_training_pipeline.py tests\test_artifact_export.py tests\test_model_manager_integration.py tests\test_m1_pipeline_integration.py -v --tb=short`
   - Result: **30 passed in 68.17s** (0 failed, 0 skipped).
   - Includes:
     - `test_pcap_live_collector_vs_dataset_preparer_l3_feature_parity` — proves byte-for-byte / float64 equality (`rtol=1e-9, atol=1e-9`) across all 28 canonical features between `NetworkCollector` + `FlowAggregator` and `extract_raw_flows_from_pcap()` -> `ReproducibleDatasetPreparer.prepare_from_pcap()` -> `TrainingPipeline(require_l3_byte_parity=True)`, and verifies `TrainingPipeline` rejects `l4_payload_only` splits with `FeatureCompatibilityError`.
     - `test_export_bundle_rejects_mismatched_byte_semantics_when_strict` — verifies manifest `byte_semantics` / `feature_definition` export and `FeatureCompatibilityError` enforcement in `ModelManager.load_bundle()`.
     - `test_pipeline_strict_feature_parity_rejects_l4_and_accepts_l3` — verifies `NetSentinelPipeline(strict_feature_parity=True)` gracefully falls back when given an `l4_payload_only` bundle and reports `l3_ip_total_aligned` end-to-end on real PCAP flows with an `l3_ip_total` bundle.
     - `test_ingestion_refuses_to_mix_l3_and_l4_byte_semantics` — verifies `CSVIngestionEngine.ingest()` raises `ValueError` on mixed L3/L4 CSV inputs.

2. **Full Repository Test Suite:**
   - Command: `.\.venv\Scripts\pytest.exe -q`
   - Result: **136 passed in 89.25s** (0 failed, 0 skipped across all 28 test modules).

3. **Dependency Consistency Check:**
   - Command: `.\.venv\Scripts\python.exe -m pip check`
   - Result: `No broken requirements found.` (exit code `0`).

4. **Package Import & Canonical Schema Verification:**
   - Command: `.\.venv\Scripts\python.exe -c "import agent, data_pipeline, detection, training, dashboard, dashboard.app; from detection.schema import SCHEMA_VERSION, CANONICAL_SCHEMA_HASH, CANONICAL_BYTE_SEMANTICS, CANONICAL_FEATURE_NAMES, CANONICAL_CLASSES; print('IMPORTS_OK', SCHEMA_VERSION, len(CANONICAL_FEATURE_NAMES), CANONICAL_SCHEMA_HASH, CANONICAL_BYTE_SEMANTICS, CANONICAL_CLASSES)"`
   - Result: `IMPORTS_OK 2.0.0 28 6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a l3_ip_total ('NORMAL', 'DOS_DDOS', 'PORT_SCAN', 'BRUTE_FORCE', 'BOTNET', 'WEB_ATTACK')`.

5. **Verification Category Separation:**
   - **Synthetic model tests:** `136` suite tests verify calibration, thresholding, OOD scoring, schema/checksum guards, dashboard contracts, and strict feature-parity rejection.
   - **PCAP-based verification:** `test_pcap_replay_to_pipeline_feature_parity_and_byte_mismatch_warning`, `test_pcap_live_collector_vs_dataset_preparer_l3_feature_parity`, and `test_pipeline_strict_feature_parity_rejects_l4_and_accepts_l3` verify real Scapy PCAP parsing -> `FlowAggregator` -> `FeatureEngineer` -> `ReproducibleDatasetPreparer` -> `TrainingPipeline` -> `NetSentinelPipeline` -> `DashboardSnapshot` alignment.
   - **Actual trained model validation:** **`NOT VERIFIED`** (real trained artifacts absent locally).
   - **Offline dataset evaluation / retraining:** **`NOT RESOLVED`** (raw CIC-IDS2017 / CSE-CIC-IDS2018 datasets absent locally).
   - **Live network verification:** Passive Windows host NIC capture (`Wi-Fi`) was previously verified on baseline commit `ab42680b02269c8910cdc0c4920047c57bc664b6`; not re-executed in this ML/feature-parity milestone since live NIC capture modules (`agent/network_collector.py`, `agent/flow_aggregator.py`, `dashboard/`) were unmodified in M3.

---

## 11. Remaining Limitations

1. **Missing Real Trained Model Bundles (`NOT VERIFIED`):** `models/v2/candidate_001..003` are not present on disk or in Git. Real-artifact loading, inference calibration, and classification behavior with trained CIC weights could not be validated here.
2. **Missing Raw CIC-IDS2017 / CSE-CIC-IDS2018 PCAPs & CSVs (`NOT RESOLVED`):** Offline retraining on `l3_ip_total` PCAP-replayed flows (`prepare_from_pcap()`) and re-evaluation of the known `BOTNET` (`F1 = 0.0000`) and CSE-CIC-IDS2018 (`F1 = 0.1121`, `FPR = 24.06%`, missing `Src IP` / `PORT_SCAN`) weaknesses require supplying the raw datasets on a compute host.

---

## 12. Integration-Readiness Decision

**Decision: `PARTIALLY RESOLVED`** — **Feature Parity & Strict Bundle-Compatibility Infrastructure `RESOLVED`; Real-Model Validation `NOT VERIFIED` & Real-Dataset Retraining `NOT RESOLVED` (due to missing local datasets/artifacts)**

- **Ready for Merge Review onto Integration Branch:** The canonical `l3_ip_total` live/training feature contract, PCAP `prepare_from_pcap()` / `prepare_from_flows()` training pathway, mixed L3/L4 ingestion blocking, strict `FeatureCompatibilityError` bundle rejection, graceful baseline-only fallback, and all `136/136` automated tests pass cleanly on `feature/martin-ml-integration`.
- **Remaining Before Full ML Sign-Off / Production Release:** Supply raw CIC-IDS2017 (PCAPs preferred for `l3_ip_total` parity, including multi-day/diverse botnet traffic) on the training workstation, run `ReproducibleDatasetPreparer.prepare_from_pcap()` + `TrainingPipeline(require_l3_byte_parity=True)` -> export `models/v2/candidate_003` (or `candidate_004`), verify `ModelManager.load_bundle(..., strict_feature_parity=True)` against the real trained bundle, and record full evaluation metrics.
