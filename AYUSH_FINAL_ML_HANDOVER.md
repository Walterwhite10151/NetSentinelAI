# NETSENTINEL AI 2.0 — Final ML Handover (Member 4: Ayush)

**Prepared by:** Ayush (ML Model Training, Evaluation, Calibration & Threshold Optimization)  
**Target Recipients:** Martin Patel (System Architect & Detection Engine), Divy (Dashboard & Packaging)  
**Date:** 2026-12-23  
**Git Branch:** `feature/ayush-model-training`  
**Schema Version:** `2.0.0`  
**Canonical Schema SHA-256:** `6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`

> [!IMPORTANT]
> **Honest Scope & Status:**
> - **`candidate_003`** (`models/v2/candidate_003`, `bundle_version = "2.0.0-cic2017-opt-003"`) is the **recommended CIC-IDS2017 offline operating point** for integration testing.
> - **Unresolved limitations remain open and are NOT marked solved:** (1) `BOTNET` temporal phase drift (`0.0000` test F1), (2) CSE-CIC-IDS2018 cross-dataset generalization gap and Feature 28 (`src_unique_dst_ports_window`) incompatibility (`PSI = 11.54`), and (3) `l4_payload_only` CSV vs. `l3_ip_total` live packet-capture skew (live PCAP replay remains `NOT VERIFIED`).

---

## 1. Verified Model Bundles & SHA-256 Checksums

All three versioned bundles in `models/v2/` were verified with `ModelManager.load_bundle(..., verify_checksums=True)` (all passed):

| Bundle | `bundle_version` | `attack_threshold` / `multi_threshold` | Status |
|---|---|---|---|
| `models/v2/candidate_001` | `2.0.0-cic2017-baseline-001` | `0.15` / `0.14` | Baseline preserved untouched |
| `models/v2/candidate_002` | `2.0.0-cic2017-opt-002` | `0.66` / `0.82` | High-precision (`0.11 FP/1k`, `85.41%` recall) |
| **`models/v2/candidate_003`** | **`2.0.0-cic2017-opt-003`** | **`0.41` / `0.50`** | **Recommended CIC-IDS2017 operating point** |

### Exact `candidate_003` Artifact SHA-256 Checksums (`models/v2/candidate_003/manifest.json`)

| Artifact | SHA-256 |
|---|---|
| `rf_binary.joblib` | `5dff7ac2149ccf818406b9e27b82b0c182d1639b5d6b8a92baa40a76a6ebc9e7` |
| `xgb_binary.joblib` | `fd340734e8b102cf8c5304fe84853f70c5c2c40446db7fa6eb348f052fdc6317` |
| `rf_multiclass.joblib` | `71f9377dc3957dacd6c5396d1629579978fb7f19cea238f8aa70a8d211567372` |
| `xgb_multiclass.joblib` | `70928f1fa988020e0b20fb4348543d5ae066d65bc8c094dbd7208a9c00b39a34` |
| `isolation_forest.joblib` | `617d85a32819e3a1a321a6da62c2ff73f87d319c80273aa50ee200d9e00e54f5` |
| `ood_stats.json` | `c2553a05ede511ef4f4bed69f7ab923e9083f81fc700727614333cca37f55103` |

*(Baseline `candidate_001` and `candidate_002` checksums are recorded in their respective `manifest.json` files and were also verified.)*

---

## 2. Recommended Operating Point (`candidate_003`): Configuration & Inference Requirements

### Model Suite Configuration
- **Training Split:** `prepared/cic2017_v1/train.npz` (`1,523,784` deduplicated chronological flows across all 6 canonical classes).
- **Validation Split (used for calibration & policy):** `prepared/cic2017_v1/val.npz` (`326,526` flows).
- **`rf_binary`:** `RandomForestClassifier(n_estimators=140, max_depth=24, min_samples_leaf=2, min_samples_split=4, class_weight="balanced_subsample")` + `CalibratedClassifierCV(method="isotonic", cv=3)`.
- **`xgb_binary`:** `XGBClassifier(n_estimators=200, max_depth=7, learning_rate=0.08, min_child_weight=2.0, tree_method="hist")` + `CalibratedClassifierCV(method="sigmoid", cv=3)`.
- **`rf_multiclass`:** `RandomForestClassifier(n_estimators=140, max_depth=24, min_samples_leaf=2, class_weight="balanced_subsample")` + `CalibratedClassifierCV(method="isotonic", cv=3)`.
- **`xgb_multiclass`:** `XGBClassifier(n_estimators=200, max_depth=7, learning_rate=0.08, objective="multi:softprob", num_class=6, balanced sample weights)` + `CalibratedClassifierCV(method="isotonic", cv=3)`.
- **`isolation_forest`:** `IsolationForest(n_estimators=150, contamination=0.02, max_samples=4096)` trained on **NORMAL flows only** (`1,284,625` flows).

### Validated `DecisionPolicy` (`candidate_003`)
- `rf_binary_weight`: `0.4991` / `xgb_binary_weight`: `0.5009`
- `rf_multiclass_weight`: `0.5046` / `xgb_multiclass_weight`: `0.4954`
- `attack_threshold`: **`0.41`** (`recall_with_max_fpr(target_max_fpr=0.002)` on `val`)
- `multiclass_attack_threshold`: **`0.50`**
- `review_threshold`: **`0.16`**
- `category_min_confidence`: `0.45`
- `max_binary_disagreement`: `0.35` | `max_multiclass_jsd`: `0.30` | `max_multiclass_entropy`: `0.75` | `min_multiclass_margin`: `0.10`
- `anomaly_score_threshold`: `0.8456`
- `ood_distance_threshold`: `34.651` | `ood_out_of_range_ratio_threshold`: `0.20` | `extreme_ood_override_threshold`: `60.6393`

### Inference Requirements for Martin & Divy
1. **Unscaled Physical Canonical Units:** `FlowPreprocessor` must use `scaling_strategy="none"` (`prepared/cic2017_v1/preprocessor_bundle.json`).
2. **Exact 28-Feature Order:** `detection.schema.CANONICAL_FEATURE_NAMES` (`float64`, finite, bounds-checked).
3. **Runtime Dependencies:** Python `>=3.11` (verified on `3.12.16`), `numpy>=1.26.0`, `pandas>=2.2.0`, `scikit-learn>=1.5.0`, `xgboost>=2.1.0`, `shap>=0.46.0`, `pydantic>=2.7.0`, `joblib>=1.4.0`.
4. **Offline Inference Throughput (from `candidate_002` weights, `scripts/benchmark_inference.py`):** `178.8 ms` bundle load (`candidate_001` baseline), `2,352.3 flows/sec` at batch `1024` (offline matrix inference + `DecisionEngine` CPU routing only; excludes live capture & SHAP).

---

## 3. Evaluation Metrics (`candidate_003`, Untouched CIC-IDS2017 Test Set, `N = 325,828`)

### Binary (`NORMAL` = `274,877`, `ATTACK` = `50,951`, `attack_threshold = 0.41`)

| Model | Precision | Recall | F1 | ROC-AUC | PR-AUC | FPR | FP / 1k Benign | Brier | ECE | Confusion Matrix `[[TN, FP], [FN, TP]]` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `rf_binary` | 0.9845 | **0.9429** | **0.9633** | 0.9969 | 0.9919 | 0.00274 | 2.74 | 0.01409 | **0.02049** | `[[274123, 754], [2910, 48041]]` |
| `xgb_binary` | 0.9834 | 0.9271 | 0.9544 | 0.9985 | 0.9939 | 0.00290 | 2.90 | **0.01091** | 0.02070 | `[[274081, 796], [3714, 47237]]` |
| **`weighted_binary_ensemble`** | **0.9870** | 0.9333 | 0.9594 | **0.9987** | **0.9944** | **0.00228** | **2.28** | 0.01146 | 0.02200 | `[[274250, 627], [3399, 47552]]` |

### Multiclass (6 Canonical Classes)

| Model | Accuracy | Macro P | Macro R | Macro F1 | Weighted F1 | ROC-AUC (OvR) | PR-AUC | Brier | ECE |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `rf_multiclass` | 0.9751 | **0.8193** | 0.7799 | 0.7982 | 0.9742 | 0.9180 | 0.8197 | 0.01761 | **0.01317** |
| `xgb_multiclass` | **0.9901** | 0.7027 | **0.8103** | 0.7345 | **0.9907** | **0.9902** | 0.8215 | **0.01209** | 0.02389 |
| **`weighted_multiclass_ensemble`** | 0.9833 | 0.8046 | 0.7953 | **0.7993** | 0.9830 | 0.9901 | **0.8225** | 0.01280 | 0.01526 |

Per-class F1 (`weighted_multiclass_ensemble`): `NORMAL = 0.9903`, `DOS_DDOS = 0.9462`, `PORT_SCAN = 0.9741`, `BRUTE_FORCE = 0.9939`, `WEB_ATTACK = 0.8910`, **`BOTNET = 0.0000`** (`0 / 200` on test).

---

## 4. Unresolved Limitations (Explicitly Open)

### A. Unresolved `BOTNET` Temporal Drift (`0.0000` Test F1)
- In CIC-IDS2017 `Friday-WorkingHours-Morning.pcap_ISCX.csv`, ARES botnet flows exhibit **intra-day phase drift**: the earliest 70% (`train`, `n=1,158`) are active C2 exchanges (`flow_duration_ms` median `66.36 ms`, `total_fwd_bytes = 207 B`, `flow_bytes_per_sec = 5,319 B/s`), whereas the later 30% (`val`, `n=248`; `test`, `n=200`) are slow 1-second zero-payload keepalive beacons (`flow_duration_ms` median `1,003.36 ms`, `total_fwd_bytes = 0 B`, `total_bwd_bytes = 18 B`, `flow_bytes_per_sec = 17.94 B/s`).
- Uncalibrated XGBoost (balanced & natural priors) and deeper isotonic RF (`max_depth=24`) all scored `0.0000` F1 on `val` `BOTNET`. **This remains unresolved** and requires multi-day/PCAP-replayed botnet captures rather than threshold tuning.

### B. CSE-CIC-IDS2018 Generalization Limitations & Feature 28 Incompatibility
- Evaluated independently on `prepared/cse_cic_ids2018_v1/external_val.npz` (`2,003,853` unique flows across `Wednesday-14-02-2018`, `Thursday-15-02-2018`, `Friday-02-03-2018`; `PORT_SCAN` and `WEB_ATTACK` absent):
  - **Feature 28 (`src_unique_dst_ports_window`) is `UNSUPPORTED`** in these 2018 ML CSVs (`Src IP` stripped) and was explicitly set to `1.0` for 28-feature inference, producing **`PSI = 11.54`** (`KS = 0.8416`) vs. 2017 training data.
  - **`candidate_003` on 2018:** Binary ensemble `P = 0.0917`, `R = 0.1440`, `F1 = 0.1121`, `FPR = 24.06%` (`240.61 FP/1k`). `rf_binary` alone scored `F1 = 0.5140` (`R = 56.91%`, `FPR = 10.89%`) vs. `xgb_binary` `F1 = 0.0912`. `BRUTE_FORCE` did not transfer (`F1 = 0.0005`).
- **Conclusion:** CIC-IDS2017 CSV-trained models do **not** generalize out-of-the-box to CSE-CIC-IDS2018 without Feature 28 parity and environment-specific threshold/domain calibration.

### C. CSV L4-Payload vs. Live L3-IP-Layer Skew (`NOT VERIFIED`)
- CIC-IDS2017/2018 CSVs report L4 payload bytes (e.g., `2.23%` of Friday DDoS flows have `0` fwd+bwd payload bytes), whereas `agent/platform_adapter.py` emits L3 IP-layer total bytes (`L3+L4+payload`). Live wire capture and PCAP replay remain `NOT VERIFIED`.

---

## 5. `UNCERTAIN_REVIEW` & `UNKNOWN_OOD` Behaviour and Implications

Observed on `20,000`-flow stratified subsamples through Martin's unmodified `DecisionEngine`:

| Dataset (`candidate_003`) | `NORMAL` | `MALICIOUS` | `UNCERTAIN_REVIEW` | `UNKNOWN_OOD` | `UNUSUAL_BEHAVIOUR` | Benign `MALICIOUS` FPR |
|---|---:|---:|---:|---:|---:|---:|
| **CIC-IDS2017 Test** (`20,000`: `16,944` benign, `3,056` attack) | 14,533 | 2,447 | **721** (`206` benign) | **2,224** (`2,144` benign) | 75 | **0.10% (`1.00/1k`)** |
| **CSE-CIC-IDS2018** (`5,000`: `4,260` benign, `740` attack) | 1,657 | 61 | **2,596** (`1,898` benign) | **597** (`575` benign) | 89 | **0.99% (`9.86/1k`)** |

**Operational Implications for Divy's Dashboard & Analysts:**
1. **Safety Guarantee Working as Designed:** `DecisionEngine` suppressed benign `MALICIOUS` false alarms to `1.00/1k` (2017) and `9.86/1k` (2018) by routing ambiguous or shifted flows to `UNCERTAIN_REVIEW` / `UNKNOWN_OOD` (`13.87%` of benign flows on 2017; `58.05%` on shifted 2018).
2. **Analyst Queue Volume:** Under `review_threshold = 0.16` and `ood_distance_threshold = 34.651`, Divy's dashboard must separate `HIGH_PRIORITY_ALERT` (`MALICIOUS`) from `ANALYST_REVIEW` (`UNCERTAIN_REVIEW` / `UNKNOWN_OOD`) and `MONITOR` (`UNUSUAL_BEHAVIOUR`) so review-queue items do not overwhelm analysts as false-positive alerts.

---

## 6. Files Required for Integration

### Model & Preprocessing Artifacts (Ignored by `.gitignore` — distribute/package locally)
- `models/v2/candidate_003/` (`manifest.json`, `ood_stats.json`, `rf_binary.joblib`, `xgb_binary.joblib`, `rf_multiclass.joblib`, `xgb_multiclass.joblib`, `isolation_forest.joblib`, `preprocessing_metadata.json`)
- `prepared/cic2017_v1/preprocessor_bundle.json` (train-only fitted `FlowPreprocessor`)
- `prepared/cic2017_v1/reference_distribution.json` (optional for `DataQualityMonitor`)

### Code & Tests on Branch `feature/ayush-model-training`
- `training/` (`__init__.py`, `config.py`, `dataset_loader.py`, `split_manager.py`, `model_factory.py`, `calibration.py`, `evaluator.py`, `threshold_optimizer.py`, `trainer.py`, `artifact_exporter.py`, `training_pipeline.py`)
- `scripts/` (`inspect_training_dataset.py`, `run_training.py`, `evaluate_models.py`, `benchmark_inference.py`)
- `tests/` (`test_training_pipeline.py`, `test_model_evaluation.py`, `test_calibration.py`, `test_threshold_optimizer.py`, `test_artifact_export.py`, `test_model_manager_integration.py`)
- `data_pipeline/ingestion.py` (surgical streaming `_detect_encoding()` fix for mid-file `cp1252` bytes)
- Reports: `AYUSH_DATASET_VALIDATION_REPORT.md`, `AYUSH_MODEL_EVALUATION_REPORT.md`, `AYUSH_FALSE_POSITIVE_ANALYSIS.md`, `AYUSH_CROSS_DATASET_VALIDATION.md`, `AYUSH_OPTIMIZATION_REPORT.md`, `AYUSH_FINAL_ML_HANDOVER.md`

---

## 7. Reproducible Commands for Martin

```bash
# 1. Verify candidate_003 bundle integrity & run inference in Python
.venv/bin/python -c "
from detection import DetectionEngine, ModelManager
import numpy as np
mgr = ModelManager.load_bundle('models/v2/candidate_003', verify_checksums=True)
engine = DetectionEngine(model_manager=mgr, explain_mode='flagged_only')
te = np.load('prepared/cic2017_v1/test.npz', allow_pickle=False)
import pandas as pd
from detection.schema import CANONICAL_FEATURE_NAMES
df = pd.DataFrame(te['X'][:10], columns=list(CANONICAL_FEATURE_NAMES))
report = engine.analyze_batch(df)
print('Bundle:', report.bundle_version, 'Verdicts:', report.verdict_counts)
"

# 2. Evaluate candidate_003 on untouched CIC-IDS2017 test set
.venv/bin/python scripts/evaluate_models.py models/v2/candidate_003 prepared/cic2017_v1/test.npz --split-name test

# 3. Evaluate candidate_003 on independent CSE-CIC-IDS2018 external validation set
.venv/bin/python scripts/evaluate_models.py models/v2/candidate_003 prepared/cse_cic_ids2018_v1/external_val.npz --split-name cse_cic_ids2018_3day

# 4. Run complete repository test suite
.venv/bin/python -m pytest -v --tb=short
```
