# NetSentinel AI 2.0 — M4: Dataset Provisioning & Real ML Training Report

**Repository:** `Walterwhite10151/NetSentinelAI`  
**Branch:** `feature/martin-real-ml-training`  
**Baseline Branch (M3):** `origin/feature/martin-ml-integration` (`7532706a962482854fdcecbd2fad51b93e91104a`)  
**Main Branch:** `main` (`7095b0f71714832cfb02b795c801f24abb4d3158` — untouched, no merge, no PR)  
**Environment:** Windows (`win32`), Python `3.14.5` (`.venv`), `pytest 9.2.0`, `scapy` installed  
**Canonical Schema:** `v2.0.0` (`CANONICAL_SCHEMA_HASH = 6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`, 28 features, 6 classes, `CANONICAL_BYTE_SEMANTICS = "l3_ip_total"`)

---

## 1. Branch & Commit Summary

- **Starting Baseline Commit SHA (`origin/feature/martin-ml-integration`):** `7532706a962482854fdcecbd2fad51b93e91104a`
- **M4 Implementation & Test Commit SHA:** `d078767eaab6ac31a309580c8ee56f31e973cb28`
- **Report Commit SHA:** Committed atop `d078767eaab6ac31a309580c8ee56f31e973cb28` on `feature/martin-real-ml-training` and pushed to `origin` (`git ls-remote origin feature/martin-real-ml-integration` vs `origin/feature/martin-real-ml-training` verified).
- **Preserved Branches & Local State:** `main` (`7095b0f71714832cfb02b795c801f24abb4d3158`), `feature/martin-ml-integration`, and all pre-existing untracked `audit/` directories (`audit/ayush_branch_review/`, `audit/independent_takeover_review/`, `audit/second_independent_review/`) remain untouched.

---

## 2. Dataset Availability and Provenance

- **Real Dataset Presence on Host:** **`NOT RESOLVED`** (zero raw CIC-IDS2017 or CSE-CIC-IDS2018 CSV/PCAP files exist in the repository, `datasets/`, `data/`, `prepared/`, or inspected workspace/external drives; sibling `ML Project` holds only legacy NetSentinel v1.0 UNSW-NB15 CSVs, which are explicitly rejected from substituting for CIC datasets via `validate_requested_dataset_id()`).
- **Provisioning Catalog & Official Sources (`RESOLVED` — Infrastructure & Documentation):**
  Implemented in `training/dataset_provisioning.py` (`PROVISIONING_CATALOG`) and `scripts/provision_datasets.py`:
  1. `cic_ids2017_pcap` (`l3_ip_total`, `supports_canonical_l3=True`):
     - Source: `https://www.unb.ca/cic/datasets/ids-2017.html`
     - Directory: `datasets/cic_ids2017/pcaps/` (excluded from Git via `.gitignore`)
     - Expected files (5): `Monday-WorkingHours.pcap`, `Tuesday-WorkingHours.pcap`, `Wednesday-WorkingHours.pcap` (alias `Wednesday-workingHours.pcap`), `Thursday-WorkingHours.pcap`, `Friday-WorkingHours.pcap`
  2. `cic_ids2017_traffic_labelling` (`l4_payload_only`, `supports_canonical_l3=False`; provides 5-tuple ground-truth labels for PCAPs + Feature 28 IPs/timestamps):
     - Source: `https://www.unb.ca/cic/datasets/ids-2017.html` (`GeneratedLabelledFlows.zip`)
     - Directory: `datasets/cic_ids2017/traffic_labelling_csv/`
     - Expected files (8): `Monday-WorkingHours.pcap_ISCX.csv`, `Tuesday-WorkingHours.pcap_ISCX.csv`, `Wednesday-workingHours.pcap_ISCX.csv`, `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`, `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv`, `Friday-WorkingHours-Morning.pcap_ISCX.csv`, `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`, `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`
  3. `cic_ids2017_ml_csv` (`l4_payload_only`, `supports_canonical_l3=False`, Feature 28 unsupported due to stripped IPs/timestamps):
     - Source: `https://www.unb.ca/cic/datasets/ids-2017.html` (`MachineLearningCSV.zip`)
     - Directory: `datasets/cic_ids2017/ml_csv/` (8 CSVs)
  4. `cse_cic_ids2018_pcap` (`l3_ip_total`, `supports_canonical_l3=True`):
     - Sources: `https://www.unb.ca/cic/datasets/ids-2018.html`, `https://registry.opendata.aws/cse-cic-ids2018/` (`s3://cse-cic-ids2018/Original Network Traffic and Log data/`, `--no-sign-request --region ca-central-1`)
     - Directory: `datasets/cse_cic_ids2018/pcaps/`
  5. `cse_cic_ids2018_csv` (`l4_payload_only`, `supports_canonical_l3=False`):
     - Sources: `https://www.unb.ca/cic/datasets/ids-2018.html`, `https://registry.opendata.aws/cse-cic-ids2018/` (`s3://cse-cic-ids2018/Processed Traffic Data for ML Algorithms/`, approx 6.4 GB total)
     - Directory: `datasets/cse_cic_ids2018/ml_csv/`
     - Expected files (10): `Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv`, `Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv`, `Friday-16-02-2018_TrafficForML_CICFlowMeter.csv`, `Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv` (alias `Tuesday-20-...`), `Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv`, `Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv`, `Friday-23-02-2018_TrafficForML_CICFlowMeter.csv`, `Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv`, `Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv`, `Friday-02-03-2018_TrafficForML_CICFlowMeter.csv`
- **Status Observed via `.\.venv\Scripts\python.exe scripts\provision_datasets.py --status`:** All 5 CIC dataset directories currently report `status: "MISSING"` locally (`total_bytes: 0`).

---

## 3. Integrity Verification & Dataset Validation

- **Integrity Verification (`RESOLVED` in code; `NOT VERIFIED` on absent real CIC downloads):**
  - `training/dataset_provisioning.py` provides streaming SHA-256 verification (`compute_sha256()`, `write_checksum_manifest()` -> `SHA256SUMS.json`, `verify_checksum_manifest()` supporting JSON and `sha256sum` formats), completeness classification (`READY`, `INCOMPLETE`, `CHECKSUM_MISMATCH`, `MISSING`), and zip-slip traversal protection in `provision_from_local_sources()`.
- **CSV & PCAP Validation (`RESOLVED` in code & tests via `training/dataset_validator.py` & `scripts/validate_dataset.py`):**
  - Validates file completeness, encoding & CSV readability, column presence (`src_ip`, `dst_ip`, `dst_port`, `timestamp`, packet & byte columns), `NaN`/Inf/duplicate/malformed/repeated-header rows, timestamp validity & range, raw & canonical 6-class counts, `UNKNOWN`/`INVALID` counts, and per-feature availability across all 28 canonical features.
  - **Canonical L3 Determination:**
    - `validate_csv_dataset_source()` explicitly returns `supports_canonical_l3_bytes=False` for CIC-IDS2017/2018 CSV profiles because CIC CSVs record `l4_payload_only` bytes without per-packet IP/L4 headers (and never fabricates header lengths).
    - `validate_pcap_dataset_source()` replays PCAPs through `extract_raw_flows_from_pcap()` -> `FlowAggregator` -> `FeatureEngineer.transform_raw_flows()`, validates canonical structural bounds, and returns `supports_canonical_l3_bytes=True`.

---

## 4. Reproducible Preprocessing Details

- **Infrastructure Status (`RESOLVED` on M3/M4 pipeline + synthetic multi-PCAP fixtures):**
  - Extended `ReproducibleDatasetPreparer` (`training/dataset_preparer.py`) and `scripts/prepare_training_dataset.py`:
    - Added `match_pcap_flows_with_csv_labels()` to attach verified ground-truth labels from companion `TrafficLabelling` CSVs onto `FlowAggregator` L3 PCAP flows by directed/reverse 5-tuple + closest timestamp (`max_time_delta_sec=120.0`), preserving unmatched flows as `UNKNOWN` (`unknown_ood.npz`, never silently mapped to `NORMAL`).
    - Added `prepare_from_labeled_pcaps()` supporting multi-day PCAP + CSV / day-label manifests with `require_l3_byte_parity=True`, strict canonical schema v2.0.0 hash validation, chronological within-file/within-class embargo splitting, train-only `FlowPreprocessor` fitting, cross-split leakage auditing, and `feature_definition` provenance export.
    - Fixed an integer-index bitwise-NOT bug in `ReproducibleDatasetPreparer._finalize_prepared_arrays()` where `np.sum(~clean_kept_mask)` produced negative counts (replaced with `len(X_all) - len(X_clean_all)`, verified by `invalid_feature_rows_removed == 0` assertion).
  - Updated `scripts/run_training.py` with `--require-l3-parity` so saved candidate configs (e.g. `configs/candidates/candidate_003.json`) enforce `require_l3_byte_parity=True` end-to-end.

---

## 5. Training Methodology

- **Training Execution Status:**
  - **Code & End-to-End Multi-PCAP Workflow:** **`RESOLVED`** (tested with Candidate 003 config derivative via `TrainingPipeline` on synthetic labeled multi-PCAP fixtures: RF binary, XGB binary, RF multiclass, XGB multiclass, Isolation Forest (`NORMAL`-only), OOD Mahalanobis stats, calibration, validation-only `recall_with_max_fpr` thresholding, and checksum-verified bundle export).
  - **Real CIC-IDS2017 / CSE-CIC-IDS2018 Training Run:** **`NOT RESOLVED`** — raw CIC PCAPs and CSVs are unavailable locally, so real-data training and investigation of real CIC `BOTNET` (`F1 = 0.0000`) and CSE-CIC-IDS2018 (`F1 = 0.1121`, `FPR ≈ 24.06%`) generalization could not be executed here.
- **Evaluator Enhancements (`training/evaluator.py`):**
  - Added `inference_latency` measurement (`n_samples`, `total_ms`, `ms_per_flow`, `flows_per_sec`) around `ModelManager.predict_raw()` in `evaluate_model_manager()` -> `FullEvaluationReport`.
  - Confirmed zero-support safeguard (`support == 0` sets `precision=None`, `recall=None`, `f1=None` and lists the class in `missing_classes`).

---

## 6. Evaluation Results

- **Real CIC Benchmark Evaluation:** **`NOT RESOLVED`** (no CIC-IDS2017 or CSE-CIC-IDS2018 datasets or trained bundles present locally; zero fabricated metrics reported).
- **Zero-Support & Latency Reporting Verification:** Verified in `tests/test_m4_dataset_provisioning_and_training.py` (`zero_support_check` asserts `per_class["BOTNET"]["support"] == 0` and `f1 is None`, and end-to-end synthetic multi-PCAP run verifies non-zero `inference_latency["flows_per_sec"]` and `6x6` confusion matrices).

---

## 7. Model Artifact Locations

- **Tracked Model Configs:** `configs/candidates/candidate_001.json`, `configs/candidates/candidate_002.json`, `configs/candidates/candidate_003.json`.
- **Expected Gitignored Target Directory (currently absent on disk):** `models/v2/candidate_003/` (and `datasets/` initialized via `python scripts/provision_datasets.py --init-layout`).
- **Real Trained Model Artifacts Available:** **None**.

---

## 8. ModelManager Loading & Actual Inference Results

- **Real CIC Trained Bundle Loading & Inference:** **`NOT VERIFIED`** (absent real trained bundles).
- **PCAP-Prepared Bundle End-to-End Integration (`RESOLVED` on synthetic multi-PCAP fixture):** Verified `ModelManager.load_bundle(..., verify_checksums=True, strict_feature_parity=True)` -> `NetSentinelPipeline(strict_feature_parity=True)` -> `DecisionEngine` -> `BatchDetectionReport` and `DashboardSnapshot` with `feature_parity["parity_status"] == "l3_ip_total_aligned"`.

---

## 9. Tests Executed and Exact Results

All checks below ran **after final code and test edits**:

1. **Focused M4 Provisioning, Validation, Export & Training Suite:**
   - Command: `.\.venv\Scripts\pytest.exe tests\test_m4_dataset_provisioning_and_training.py tests\test_dataset_preparation.py tests\test_candidate_configs.py tests\test_training_pipeline.py tests\test_artifact_export.py tests\test_model_evaluation.py tests\test_model_manager_integration.py -v --tb=short`
   - Result: **20 passed in 66.12s** (0 failed, 0 skipped; 1 `scikit-learn` `IsolationForest` `max_samples` user warning on the small 13-sample synthetic fixture train split).
2. **Full Repository Test Suite:**
   - Command: `.\.venv\Scripts\pytest.exe -q`
   - Result: **140 passed in 84.93s** (0 failed, 0 skipped across all 29 test modules).
3. **Provisioning Status CLI:**
   - Command: `.\.venv\Scripts\python.exe scripts\provision_datasets.py --status`
   - Result: Exit code `0`; accurately reported `MISSING` status, missing expected filenames, `supports_canonical_l3` flags, official URLs, and provisioning instructions across all 5 official CIC variants.
4. **Dependency Consistency Check:**
   - Command: `.\.venv\Scripts\python.exe -m pip check`
   - Result: `No broken requirements found.` (exit code `0`).
5. **Module & Provisioning Catalog Import Check:**
   - Command: `.\.venv\Scripts\python.exe -c "import agent, data_pipeline, detection, training, dashboard, dashboard.app; from training import dataset_provisioning, dataset_validator; print('M4_IMPORTS_OK', sorted(dataset_provisioning.PROVISIONING_CATALOG.keys()))"`
   - Result: `M4_IMPORTS_OK ['cic_ids2017_ml_csv', 'cic_ids2017_pcap', 'cic_ids2017_traffic_labelling', 'cse_cic_ids2018_csv', 'cse_cic_ids2018_pcap']`.

---

## 10. Remaining Blockers

1. **Provision Official CIC Datasets Outside Git (`NOT RESOLVED`):**
   - Supply `cic_ids2017_pcap` (`Monday..Friday-WorkingHours.pcap`) + `cic_ids2017_traffic_labelling` (8 CSVs) in `datasets/cic_ids2017/` (and optionally `cse_cic_ids2018_pcap` / `cse_cic_ids2018_csv` in `datasets/cse_cic_ids2018/`).
   - Command once downloaded: `.\.venv\Scripts\python.exe scripts\provision_datasets.py --ingest-local <downloaded_paths...> --dataset cic_ids2017_pcap` (repeats per dataset, writes `SHA256SUMS.json`).
2. **Validate Supplied Data & Execute Real L3 Training (`NOT VERIFIED`):**
   - Validate L3 readiness: `.\.venv\Scripts\python.exe scripts\validate_dataset.py datasets/cic_ids2017/pcaps --mode pcap --dataset-id cic_ids2017_pcap --output-json audit/m4_real_ml_training/cic2017_pcap_validation.json`
   - Prepare L3 splits from paired PCAPs + TrafficLabelling CSVs via `ReproducibleDatasetPreparer.prepare_from_labeled_pcaps(..., require_l3_byte_parity=True)`.
   - Train & export with Candidate 003: `.\.venv\Scripts\python.exe scripts\run_training.py prepared/cic2017_l3 --config configs/candidates/candidate_003.json --require-l3-parity`.
   - Verify real exported bundle through `ModelManager.load_bundle(..., verify_checksums=True, strict_feature_parity=True)` and cross-dataset evaluation (`scripts/evaluate_models.py`), paying specific attention to real `BOTNET` split temporal diversity and CSE-CIC-IDS2018 generalization.

---

## 11. Overall M4 Status

- **Provisioning, Integrity Checksum, L3/CSV Validation & Multi-PCAP Training Infrastructure:** **`RESOLVED`**
- **Real CIC Dataset Provisioning & Retraining:** **`NOT RESOLVED`** (datasets unavailable locally)
- **Real Trained Model Bundle Validation:** **`NOT VERIFIED`** (real trained artifacts unavailable locally)
