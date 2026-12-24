# NETSENTINEL AI 2.0 — Ayush's Model Evaluation Report (`candidate_001`)

**Author:** Ayush (ML Model Training, Evaluation, Calibration & Threshold Optimization)  
**Date:** 2026-12-23  
**Git Branch:** `feature/ayush-model-training`  
**Bundle Evaluated:** `models/v2/candidate_001` (`bundle_version = "2.0.0-cic2017-baseline-001"`)  
**Schema Version:** `2.0.0` (`CANONICAL_SCHEMA_HASH = 6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`)

> [!IMPORTANT]
> **Evaluation Discipline:** All models were trained exclusively on `prepared/cic2017_v1/train.npz` (`1,523,784` flows), calibrated and threshold-tuned exclusively on `prepared/cic2017_v1/val.npz` (`326,526` flows), and evaluated once on the untouched `prepared/cic2017_v1/test.npz` (`325,828` flows). Exact cross-split canonical duplicate overlap is **0**.

---

## 1. Training Summary, Resources & Selected Hyperparameters

### Training Command
```bash
.venv/bin/python - <<'PY'
# Executed TrainingPipeline on prepared/cic2017_v1 -> models/v2/candidate_001
PY
```
*(Reproducible equivalent via CLI: `.venv/bin/python scripts/run_training.py prepared/cic2017_v1 --candidate-name candidate_001 --bundle-version 2.0.0-cic2017-baseline-001 --n-jobs 6 --no-search --rf-estimators 100 --xgb-estimators 150 --target-max-fpr 0.02`)*

### Resource & Timing Profile

| Component | Training Time (s) | Notes |
|---|---:|---|
| `rf_binary` | 111.05 | `RandomForestClassifier(n_estimators=100, max_depth=16, min_samples_leaf=4, min_samples_split=8, class_weight="balanced_subsample", n_jobs=6)` + `CalibratedClassifierCV(sigmoid, cv=3)` |
| `xgb_binary` | 11.56 | `XGBClassifier(n_estimators=150, max_depth=6, learning_rate=0.08, min_child_weight=2.0, tree_method="hist", scale_pos_weight=5.37)` + `CalibratedClassifierCV(sigmoid, cv=3)` |
| `rf_multiclass` | 135.98 | `RandomForestClassifier(n_estimators=100, max_depth=16, min_samples_leaf=4, class_weight="balanced_subsample", n_jobs=6)` + `CalibratedClassifierCV(sigmoid, cv=3)` |
| `xgb_multiclass` | 76.70 | `XGBClassifier(n_estimators=150, max_depth=6, learning_rate=0.08, objective="multi:softprob", num_class=6, balanced sample weights)` + `CalibratedClassifierCV(sigmoid, cv=3)` |
| `isolation_forest` | 11.63 | `IsolationForest(n_estimators=150, contamination=0.02, max_samples=4096)` trained on **NORMAL only** (`1,284,625` flows) |
| `ood_reference` | 8.52 | `OODReferenceStats.fit()` across all 6 canonical training classes |
| **Total `ModelSuiteTrainer.fit()`** | **401.88 s** | Peak traced Python memory: **1,383.04 MB** |
| **Total End-to-End Pipeline (incl. eval + export)** | **428.9 s** | Exported bundle size: **21.77 MB** (core artifacts **21.61 MB**), reload & SHA-256 verified |

---

## 2. Validated `DecisionPolicy` (Tuned on Validation Split Only)

| Parameter | Value | Source |
|---|---|---|
| `rf_binary_weight` / `xgb_binary_weight` | `0.4994` / `0.5006` | Validation `PR-AUC * (1 - Brier)` |
| `rf_multiclass_weight` / `xgb_multiclass_weight` | `0.5025` / `0.4975` | Validation `macro-F1` |
| `attack_threshold` | `0.15` | Validation `recall_with_max_fpr` (`target_max_fpr = 0.02`) |
| `multiclass_attack_threshold` | `0.14` | Validation `recall_with_max_fpr` (`target_max_fpr = 0.02`) |
| `review_threshold` | `0.14` | Clamped below `attack_threshold` |
| `anomaly_score_threshold` | `0.8456` | Validation benign 98th percentile |
| `ood_distance_threshold` | `34.651` | Validation 99th percentile |
| `extreme_ood_override_threshold` | `60.6393` | `1.75 * ood_distance_threshold` |

---

## 3. Binary Model Evaluation (`NORMAL` vs `ATTACK`) — Untouched Test Set (`N = 325,828`)

*(Benign = `274,877`, Attack = `50,951`, evaluated at `attack_threshold = 0.15`)*

| Model | Precision | Recall | F1 | ROC-AUC | PR-AUC | FPR | FNR | FP / 1k Benign | Brier | ECE | Confusion Matrix `[[TN, FP], [FN, TP]]` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `rf_binary` | 0.9003 | **0.9877** | 0.9420 | 0.9982 | 0.9932 | 0.02027 | 0.01231 | 20.27 | 0.01455 | 0.02770 | `[[269305, 5572], [627, 50324]]` |
| `xgb_binary` | **0.9372** | 0.9864 | **0.9612** | **0.9988** | **0.9948** | **0.01224** | 0.01362 | **12.24** | **0.01093** | **0.02068** | `[[271512, 3365], [694, 50257]]` |
| `weighted_binary_ensemble` | 0.9223 | 0.9870 | 0.9536 | 0.9987 | 0.9946 | 0.01540 | 0.01301 | 15.40 | 0.01176 | 0.02612 | `[[270643, 4234], [663, 50288]]` |

---

## 4. Multiclass Model Evaluation (6 Canonical Classes) — Untouched Test Set (`N = 325,828`)

| Model | Accuracy | Macro Precision | Macro Recall | Macro F1 | Weighted F1 | Macro ROC-AUC (OvR) | Macro PR-AUC | Brier | ECE |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `rf_multiclass` | 0.9706 | **0.8195** | 0.7683 | 0.7918 | 0.9694 | **0.997854** | **0.8282** | 0.02080 | **0.00821** |
| `xgb_multiclass` | **0.9876** | 0.6191 | **0.8149** | 0.6784 | **0.9888** | 0.996733 | 0.8231 | **0.01262** | 0.02256 |
| `weighted_multiclass_ensemble` | 0.9820 | 0.8029 | 0.7893 | **0.7952** | 0.9818 | 0.996697 | 0.8230 | 0.01423 | 0.01837 |

### Per-Class Test Breakdown (`weighted_multiclass_ensemble`)

| Class | Test Support | Precision | Recall | F1 | PR-AUC (OvR) |
|---|---:|---:|---:|---:|---:|
| `NORMAL` | 274,877 | 0.9807 | 0.9985 | 0.9895 | 0.9998 |
| `DOS_DDOS` | 48,177 | 0.9976 | 0.8929 | 0.9424 | 0.9971 |
| `PORT_SCAN` | 1,009 | 1.0000 | 0.9326 | 0.9651 | 0.9795 |
| `BRUTE_FORCE` | 1,313 | 0.9806 | 0.9992 | 0.9898 | 0.9992 |
| `BOTNET` | 200 | **0.0000** | **0.0000** | **0.0000** | **0.0177** |
| `WEB_ATTACK` | 252 | 0.8582 | 0.9127 | 0.8846 | 0.9445 |

### Confusion Matrix (`weighted_multiclass_ensemble`, Test Set)
*(Rows = True Class, Columns = Predicted Class: `NORMAL, DOS_DDOS, PORT_SCAN, BRUTE_FORCE, BOTNET, WEB_ATTACK`)*

| True \ Pred | `NORMAL` | `DOS_DDOS` | `PORT_SCAN` | `BRUTE_FORCE` | `BOTNET` | `WEB_ATTACK` |
|---|---:|---:|---:|---:|---:|---:|
| `NORMAL` | 274,453 | 75 | 0 | 19 | 319 | 11 |
| `DOS_DDOS` | 5,132 | 43,016 | 0 | 3 | 0 | 26 |
| `PORT_SCAN` | 42 | 26 | 941 | 0 | 0 | 0 |
| `BRUTE_FORCE` | 0 | 0 | 0 | 1,312 | 0 | 1 |
| `BOTNET` | **200** | 0 | 0 | 0 | 0 | 0 |
| `WEB_ATTACK` | 17 | 1 | 0 | 4 | 0 | 230 |

---

## 5. Isolation Forest & `DecisionEngine` Evaluation

### Isolation Forest (Unsupervised Novelty Signal — Test Set)
- **Threshold (`anomaly_score_threshold`):** `0.8456`
- **Benign anomaly rate:** `0.0082` (`8.2` per `1,000` benign flows)
- **Attack anomaly rate:** `0.2527`
- **Unsupervised ROC-AUC / PR-AUC separation:** `0.8448` / `0.5981`
- *(Note: Isolation Forest anomalies are never treated as confirmed attacks; they route to `UNUSUAL_BEHAVIOUR` or `UNKNOWN_OOD`.)*

### End-to-End `DecisionEngine` Routing (20,000-flow stratified test subsample)
- **Benign flagged `MALICIOUS` FPR:** `0.010682` (`10.68` FP / 1k benign)
- **Benign routed to `UNCERTAIN_REVIEW` or `UNKNOWN_OOD`:** `13.60%`
- **Attack confirmed `MALICIOUS` recall:** `0.9041`
- **Attack confirmed `MALICIOUS` precision:** `0.9385`
- **Attack missed as `NORMAL` FNR:** `0.0072`
- **Attack category accuracy (given `MALICIOUS`):** `0.9168`

### Out-of-Taxonomy OOD Stress Test (`unknown_ood.npz`, 47 flows)
- `Infiltration` (`36` flows): `24` (`66.7%`) → `UNKNOWN_OOD`, `3` → `UNUSUAL_BEHAVIOUR`, `8` → `NORMAL`, `1` → `MALICIOUS`
- `Heartbleed` (`11` flows): `10` → `MALICIOUS`, `1` → `UNKNOWN_OOD`

---

## 6. Provisional Engineering Target Checks (Honest Assessment)

| Objective | Target | Actual (Test) | Status | Root Cause / Diagnosis |
|---|---|---:|---|---|
| Binary Precision | `>= 95.00%` | `92.23%` | **NOT MET** | `recall_with_max_fpr` selected `attack_threshold=0.15` (lowest cutoff under `FPR<=2%`); at `0.50` on val, precision is `99.45%` with `FPR=0.10%`. |
| Binary FPR | `<= 2.00%` | `1.54%` | **PASS** | Meets target, though reducible >10× with higher `attack_threshold`. |
| Binary Attack Recall | `>= 90.00%` | `98.70%` | **PASS** | Exceeds target by `+8.70%`. |
| Multiclass Macro F1 | `>= 90.00%` | `79.52%` | **NOT MET** | Entirely driven by `BOTNET` (`F1=0.0000`, 200/200 predicted `NORMAL`). Excluding `BOTNET`, mean F1 across the other 5 classes is `0.9543`. |

---

## 7. Inference Latency & Bundle Benchmark (`scripts/benchmark_inference.py`)

Measured on `prepared/cic2017_v1/test.npz` (offline canonical matrix inference + `DecisionEngine` CPU routing ONLY; excludes live packet capture, flow aggregation, and SHAP):

| Batch Size | Model Inference (ms) | DecisionEngine (ms) | Total Median (ms) | Throughput (flows/sec) | Peak Python RAM (KB) |
|---:|---:|---:|---:|---:|---:|
| 1 | 103.57 | 0.32 | 103.89 | 9.6 | 157.0 |
| 32 | 102.44 | 9.39 | 111.83 | 286.2 | 172.2 |
| 128 | 103.58 | 37.92 | 141.50 | 904.6 | 231.7 |
| 512 | 106.73 | 153.06 | 259.78 | 1,970.9 | 574.6 |
| 1024 | 127.34 | 307.98 | 435.32 | 2,352.3 | 1,073.9 |

- **Bundle Load Time (incl. SHA-256 verification):** `178.8 ms`
- **Status:** `VERIFIED` on CIC-IDS2017 CSVs; live PCAP/wire capture parity remains `NOT VERIFIED` (`l4_payload_only` vs `l3_ip_total`).
