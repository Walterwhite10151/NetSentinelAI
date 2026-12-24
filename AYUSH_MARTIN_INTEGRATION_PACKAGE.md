# NETSENTINEL AI 2.0 — Final Integration Package for Martin (Member 4: Ayush)

**Prepared by:** Ayush (ML Model Training, Evaluation, Calibration & Threshold Optimization)  
**Recipient:** Martin Patel (`Walterwhite10151`, Project Lead & Central Detection Engine Owner)  
**Git Branch:** `feature/ayush-model-training`  
**Date:** 2026-12-23  
**Recommended Bundle:** `models/v2/candidate_003` (`bundle_version = "2.0.0-cic2017-opt-003"`)  
**Canonical Schema:** `v2.0.0` (`CANONICAL_SCHEMA_HASH = 6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`)

> [!IMPORTANT]
> This package consolidates [AYUSH_INTEGRATION_READINESS.md](AYUSH_INTEGRATION_READINESS.md) and [AYUSH_FINAL_ML_HANDOVER.md](AYUSH_FINAL_ML_HANDOVER.md) into a single integration reference for Martin. No source code, model bundles, or other members' files were modified during preparation.

---

## 1. Recommended Model Bundle (`candidate_003`)

- **Path:** `models/v2/candidate_003/`
- **Bundle Version:** `2.0.0-cic2017-opt-003`
- **Validated Operating Point (tuned on `val.npz` only):**
  - `attack_threshold = 0.41` | `multiclass_attack_threshold = 0.50` | `review_threshold = 0.16`
  - `rf_binary_weight = 0.4991` / `xgb_binary_weight = 0.5009`
  - `rf_multiclass_weight = 0.5046` / `xgb_multiclass_weight = 0.4954`
  - `anomaly_score_threshold = 0.8456` | `ood_distance_threshold = 34.651` | `extreme_ood_override_threshold = 60.6393`
- **Untouched CIC-IDS2017 Test Summary (`N = 325,828`):**
  - Binary ensemble: `Precision = 0.9870`, `Recall = 0.9333`, `F1 = 0.9594`, `ROC-AUC = 0.9987`, `PR-AUC = 0.9944`, `FPR = 0.00228` (`2.28 FP/1k benign`).
  - Multiclass ensemble: `Accuracy = 0.9833`, `Macro F1 = 0.7993` (`5`-class non-`BOTNET` mean F1 `0.9611`; `BOTNET = 0.0000`), `Weighted F1 = 0.9830`, `Brier = 0.01280`, `ECE = 0.01526`.
  - `DecisionEngine` (20k test subsample): `0.10%` benign `MALICIOUS` FPR (`1.00 FP/1k`), `99.18%` attack category accuracy given `MALICIOUS`, `13.87%` benign routed to `UNCERTAIN_REVIEW`/`UNKNOWN_OOD`.

*(Baseline `models/v2/candidate_001` and high-precision `models/v2/candidate_002` remain preserved untouched for comparison/rollback.)*

---

## 2. Exact Runtime Files & Directories Martin Must Receive

### A. Out-of-Band Artifacts (Git-Ignored — Required at Runtime)
Because `.gitignore` excludes `models/*/`, `models/*.joblib`, `models/*.json`, `prepared/`, and `datasets/`, **these artifacts are NOT in Git** and must be copied/packaged into the deployment directory:

1. **`models/v2/candidate_003/`** (all 6 integrity-checked core files + `manifest.json`):
   - `manifest.json`
   - `ood_stats.json` (SHA-256: `c2553a05ede511ef4f4bed69f7ab923e9083f81fc700727614333cca37f55103`)
   - `rf_binary.joblib` (SHA-256: `5dff7ac2149ccf818406b9e27b82b0c182d1639b5d6b8a92baa40a76a6ebc9e7`)
   - `xgb_binary.joblib` (SHA-256: `fd340734e8b102cf8c5304fe84853f70c5c2c40446db7fa6eb348f052fdc6317`)
   - `rf_multiclass.joblib` (SHA-256: `71f9377dc3957dacd6c5396d1629579978fb7f19cea238f8aa70a8d211567372`)
   - `xgb_multiclass.joblib` (SHA-256: `70928f1fa988020e0b20fb4348543d5ae066d65bc8c094dbd7208a9c00b39a34`)
   - `isolation_forest.joblib` (SHA-256: `617d85a32819e3a1a321a6da62c2ff73f87d319c80273aa50ee200d9e00e54f5`)
   - Companion metadata: `preprocessing_metadata.json`, `evaluation_report.json`, `threshold_sweep.json`
2. **`prepared/cic2017_v1/preprocessor_bundle.json`** (train-only fitted `FlowPreprocessor` with `scaling_strategy="none"`, `fit_row_count=1,523,784`, SHA-256 verified).
3. *(Optional for drift monitoring)* **`prepared/cic2017_v1/reference_distribution.json`** (for `DataQualityMonitor`).
4. *(Optional for offline re-evaluation)* `prepared/cic2017_v1/test.npz` and `prepared/cse_cic_ids2018_v1/external_val.npz`.

### B. Tracked Files on Branch `feature/ayush-model-training`
- `training/` (11 modules: `__init__.py`, `config.py`, `dataset_loader.py`, `split_manager.py`, `model_factory.py`, `calibration.py`, `evaluator.py`, `threshold_optimizer.py`, `trainer.py`, `artifact_exporter.py`, `training_pipeline.py`)
- `scripts/` (`inspect_training_dataset.py`, `run_training.py`, `evaluate_models.py`, `benchmark_inference.py`)
- `tests/` (`test_training_pipeline.py`, `test_model_evaluation.py`, `test_calibration.py`, `test_threshold_optimizer.py`, `test_artifact_export.py`, `test_model_manager_integration.py`)
- `data_pipeline/ingestion.py` (streaming `_detect_encoding()` fix for mid-file `cp1252` bytes)
- Documentation: `AYUSH_DATASET_VALIDATION_REPORT.md`, `AYUSH_MODEL_EVALUATION_REPORT.md`, `AYUSH_FALSE_POSITIVE_ANALYSIS.md`, `AYUSH_CROSS_DATASET_VALIDATION.md`, `AYUSH_OPTIMIZATION_REPORT.md`, `AYUSH_FINAL_ML_HANDOVER.md`, `AYUSH_INTEGRATION_READINESS.md`, `AYUSH_MARTIN_INTEGRATION_PACKAGE.md`

---

## 3. Dependencies & Installation Commands

Core ML runtime requires **Python `>=3.11`** (verified on `3.12.16`). Full system runtime (including Vivek's capture & Divy's dashboard) requires installing from `requirements.txt`:

```bash
# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

```powershell
# Windows (PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
```

- **Note on `.venv`:** Currently `scapy>=2.5.0` and `streamlit>=1.36.0` are declared in `requirements.txt` and `pyproject.toml`, but are **not** yet installed in the local `.venv`.
- **Optional `pyproject.toml` packaging note:** `[tool.setuptools.packages.find]` currently includes `["detection*", "agent*", "data_pipeline*"]`; add `"training*"` only if Martin wants `training` included in wheel/editable installs.

---

## 4. Loading Model, Preprocessor & `DetectionEngine` Integration Interface

```python
from data_pipeline import FlowPreprocessor
from detection import DetectionEngine, LocalBaselineTracker, ModelManager

# 1. Load & SHA-256 verify candidate_003 (loads 5 models, OODReferenceStats & DecisionPolicy)
model_manager = ModelManager.load_bundle(
    "models/v2/candidate_003",
    verify_checksums=True,
)

# 2. Load train-fitted FlowPreprocessor (scaling_strategy="none" — unscaled physical units)
preprocessor = FlowPreprocessor.load(
    "prepared/cic2017_v1/preprocessor_bundle.json",  # or models/v2/candidate_003/preprocessing_metadata.json
    verify_checksum=True,
)

# 3. Initialize LocalBaselineTracker & DetectionEngine
baseline_tracker = LocalBaselineTracker(
    db_path="data/local_baseline.db",
    min_warmup_flows=200,
)
engine = DetectionEngine(
    model_manager=model_manager,
    baseline_tracker=baseline_tracker,
    explain_mode="flagged_only",
)

# 4. Live Collector -> Preprocessor -> DetectionEngine loop
# raw_flows = collector.collect_batch(max_flows=100, timeout_sec=5.0)
# batch = preprocessor.transform(raw_flows)
# if batch.records:  # guard against empty batches (DetectionEngine rejects 0-row batches)
#     report = engine.analyze_batch(batch)
```

### Verified Interface Guarantees
- `ModelManager.load_bundle()` enforces `SCHEMA_VERSION == "2.0.0"`, `CANONICAL_SCHEMA_HASH`, and SHA-256 checksums for all 6 artifacts.
- `ProcessedFlowBatch` enforces exact `CANONICAL_FEATURE_NAMES` (28 finite `float64` features in physical units).
- `BatchDetectionReport` returns passive-only `RecommendedAction` values (`LOG_ONLY`, `MONITOR`, `ANALYST_REVIEW`, `HIGH_PRIORITY_ALERT`), `Verdict` (`NORMAL`, `MALICIOUS`, `UNUSUAL_BEHAVIOUR`, `UNKNOWN_OOD`, `UNCERTAIN_REVIEW`), `ShapExplanation` with epistemic disclaimer, and `DecisionBreakdown`.

---

## 5. Unresolved Limitations & Live Traffic Validation Requirements

Martin and Divy must account for these **open, unresolved** limitations during integration:

1. **Live Traffic & PCAP Replay (`NOT VERIFIED`):**
   - `candidate_003` was trained on CIC-IDS2017 `TrafficLabelling` CSVs (`byte_semantics = "l4_payload_only"`), whereas live capture (`agent/platform_adapter.py`) emits `l3_ip_total` bytes (`L3+L4+payload`).
   - **Required before production release:** Install `scapy>=2.5.0` (+ Npcap/libpcap/ChmodBPF), run `data_pipeline.feature_engineering.extract_raw_flows_from_pcap()` on raw `.pcap` captures, verify `l3_ip_total` feature parity, and validate/retrain on PCAP-replayed flows.
2. **Unresolved `BOTNET` Temporal Drift (`0.0000` Test F1):**
   - CIC-IDS2017 `Friday-WorkingHours-Morning` ARES botnet flows shift from active C2 exchanges (`train`) to slow zero-payload keepalive beacons (`val`/`test`), yielding `0 / 200` test recall. Multi-day/PCAP-replayed botnet data is required to solve this.
3. **CSE-CIC-IDS2018 Generalization Gap & Feature 28 Shift:**
   - Standard 2018 ML CSVs lack `Src IP` (`src_unique_dst_ports_window` is `UNSUPPORTED`, causing `PSI = 11.54` when set to `1.0`). At `thr = 0.41`, `candidate_003` achieves `F1 = 0.1121` (`240.61 FP/1k`) on 2018; `DecisionEngine` routes `58.05%` of shifted benign flows to `UNCERTAIN_REVIEW`/`UNKNOWN_OOD` (`0.99%` `MALICIOUS` FPR).
4. **Dashboard Review-Queue Separation:**
   - On CIC-IDS2017 test, `13.87%` of benign flows route to `UNCERTAIN_REVIEW` / `UNKNOWN_OOD`. Divy's dashboard must separate `HIGH_PRIORITY_ALERT` (`MALICIOUS`) from `ANALYST_REVIEW` (`UNCERTAIN_REVIEW`/`UNKNOWN_OOD`) so review items do not appear as confirmed attack alerts.

---

## 6. Verification Commands for Martin

```bash
# Run full test suite (85 passed)
.venv/bin/python -m pytest -v --tb=short

# Evaluate candidate_003 on untouched CIC-IDS2017 test set
.venv/bin/python scripts/evaluate_models.py models/v2/candidate_003 prepared/cic2017_v1/test.npz --split-name test
```
