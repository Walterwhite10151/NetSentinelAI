# NETSENTINEL AI 2.0 — Ayush's Model Optimization & Experiment Report

**Author:** Ayush (ML Model Training, Evaluation, Calibration & Threshold Optimization)  
**Date:** 2026-12-23  
**Git Branch:** `feature/ayush-model-training`  
**Schema Version:** `2.0.0` (`CANONICAL_SCHEMA_HASH = 6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`)

> [!IMPORTANT]
> **Strict Experimental Discipline:**
> - `models/v2/candidate_001` was preserved completely untouched (`allow_overwrite=False`).
> - All hyperparameter selection, calibration selection (`none` / `sigmoid` / `isotonic`), and `DecisionPolicy` threshold optimization were performed **strictly on `prepared/cic2017_v1/train.npz` and `val.npz`**.
> - `prepared/cic2017_v1/test.npz` (`325,828` flows) remained untouched during tuning.
> - `prepared/cse_cic_ids2018_v1/external_val.npz` (`2,003,853` flows) remained completely independent for external validation.

---

## 1. Optimization Objectives & Experimental Design

Following the baseline `candidate_001` audit ([AYUSH_MODEL_EVALUATION_REPORT.md](AYUSH_MODEL_EVALUATION_REPORT.md), [AYUSH_FALSE_POSITIVE_ANALYSIS.md](AYUSH_FALSE_POSITIVE_ANALYSIS.md)), three optimization tracks were executed:

| Candidate | Bundle Version | Training Config | Calibration Selection (Val) | Threshold Objective (Val) | `attack_threshold` / `multi_threshold` |
|---|---|---|---|---|---|
| **`candidate_001`** *(Baseline)* | `2.0.0-cic2017-baseline-001` | RF(`100, depth=16, leaf=4`), XGB(`150, depth=6`) | Forced `sigmoid` | `recall_with_max_fpr(0.02)` | `0.15` / `0.14` |
| **`candidate_002`** *(High-Precision)* | `2.0.0-cic2017-opt-002` | RF(`140, depth=24, leaf=2`), XGB(`200, depth=7, lr=0.08`) + bounded val search | **Compared `none`/`sigmoid`/`isotonic`** | `f_beta_with_max_fpr(beta=0.5, fpr<=0.005)` | `0.66` / `0.82` |
| **`candidate_003`** *(Recommended Balanced)* | `2.0.0-cic2017-opt-003` | Same trained weights as `candidate_002` | Same (`isotonic` on 3/4 slots) | `recall_with_max_fpr(fpr<=0.002)` | **`0.41` / `0.50`** |

---

## 2. Hyperparameter Search & Calibration Results (Validation Split Only)

### A. Bounded Hyperparameter Search (`candidate_002`)
All 4 supervised slots evaluated `baseline` vs. `3` bounded search candidates on `val`:
- `rf_binary`: baseline `depth=24, leaf=2, n_est=140` achieved `PR-AUC=0.998938, Brier=0.001258, F1@0.5=0.995863` (no candidate beat it by `>= 0.0005`).
- `xgb_binary`: baseline `depth=7, n_est=200, lr=0.08` achieved `PR-AUC=0.998679, Brier=0.001284, F1@0.5=0.995322`.
- `rf_multiclass`: baseline `depth=24, leaf=2, n_est=140` achieved `MacroF1=0.825302, WtF1=0.998216` (up from `candidate_001` `MacroF1=0.8200`).
- `xgb_multiclass`: baseline `depth=7, n_est=200, lr=0.08` achieved `MacroF1=0.815640, WtF1=0.997926` (up from `candidate_001` `MacroF1=0.8119`).

### B. Calibration Method Comparison (`none` vs `sigmoid` vs `isotonic` on Validation)

| Model Slot | `none` (Brier / ECE) | `sigmoid` (Brier / ECE) | `isotonic` (Brier / ECE) | Selected |
|---|---:|---:|---:|---|
| `rf_binary` | 0.00126 / 0.00063 | 0.00546 / 0.01740 | **0.00429 / 0.01255** | **`isotonic`** |
| `xgb_binary` | 0.00128 / 0.00109 | **0.00296 / 0.01168** | 0.00331 / 0.01188 | **`sigmoid`** |
| `rf_multiclass` | 0.00163 / 0.00056 | 0.00328 / 0.01645 | **0.00176 / 0.00670** | **`isotonic`** |
| `xgb_multiclass` | 0.00180 / 0.00153 | 0.00438 / 0.01340 | **0.00432 / 0.01263** | **`isotonic`** |

*(Because `prefer_calibrated=True` in `evaluate_calibration_methods`, calibrated CV models are preferred when within `0.005` Brier of uncalibrated; `isotonic` outperformed `sigmoid` on 3 of 4 slots.)*

---

## 3. Master Experiment Comparison — Untouched CIC-IDS2017 Test Set (`N = 325,828`)

### A. Binary Classification (`weighted_binary_ensemble`) & `DecisionEngine`

| Candidate | `attack_thr` | Precision | Recall | F1 | ROC-AUC | PR-AUC | FPR | FP / 1k Benign | Confusion Matrix `[[TN, FP], [FN, TP]]` | DE Benign `MALICIOUS` FPR | DE Category Acc |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|
| **`candidate_001`** | 0.15 | 0.9223 | **0.9870** | 0.9536 | **0.9987** | **0.9946** | 0.01540 | 15.40 | `[[270643, 4234], [663, 50288]]` | 1.07% (`10.68/1k`) | 91.68% |
| **`candidate_002`** | 0.66 | **0.9993** | 0.8541 | 0.9210 | **0.9987** | 0.9944 | **0.00011** | **0.11** | `[[274846, 31], [7432, 43519]]` | **0.00% (`0.00/1k`)** | **99.86%** |
| **`candidate_003`** | **0.41** | **0.9870** | **0.9333** | **0.9594** | **0.9987** | 0.9944 | **0.00228** | **2.28** | `[[274250, 627], [3399, 47552]]` | **0.10% (`1.00/1k`)** | **99.18%** |

#### Provisional Target Check Summary (Test Set)

| Target | Objective | `candidate_001` | `candidate_002` | **`candidate_003`** |
|---|---|---|---|---|
| Binary Precision | `>= 95.00%` | 92.23% (FAIL) | 99.93% (PASS) | **98.70% (PASS)** |
| Binary FPR | `<= 2.00%` | 1.54% (PASS) | 0.011% (PASS) | **0.228% (PASS)** |
| Binary Attack Recall | `>= 90.00%` | 98.70% (PASS) | 85.41% (FAIL) | **93.33% (PASS)** |
| Multiclass Macro F1 | `>= 90.00%` | 79.52% (FAIL) | 79.93% (FAIL) | **79.93% (FAIL — `BOTNET` shift)** |

### B. Multiclass Comparison (`weighted_multiclass_ensemble`, Test Set)

| Metric / Class | `candidate_001` | `candidate_002` / `003` | Delta |
|---|---:|---:|---:|
| Overall Accuracy | 0.9820 | **0.9833** | +0.0013 |
| Macro F1 (6-class) | 0.7952 | **0.7993** | +0.0041 |
| Weighted F1 | 0.9818 | **0.9830** | +0.0012 |
| Multiclass Brier / ECE | 0.01423 / 0.01837 | **0.01280 / 0.01526** | **−10.0% Brier / −16.9% ECE** |
| `NORMAL` F1 (`sup=274,877`) | 0.9895 | **0.9903** | +0.0008 |
| `DOS_DDOS` F1 (`sup=48,177`) | 0.9424 | **0.9462** | +0.0038 |
| `PORT_SCAN` F1 (`sup=1,009`) | 0.9651 | **0.9741** | +0.0090 |
| `BRUTE_FORCE` F1 (`sup=1,313`) | 0.9898 | **0.9939** | +0.0041 |
| `WEB_ATTACK` F1 (`sup=252`) | 0.8846 | **0.8910** | +0.0064 |
| `BOTNET` F1 (`sup=200`) | 0.0000 | 0.0000 | 0.0000 *(see §4)* |
| **5-Class Non-BOTNET Mean F1** | 0.9543 | **0.9611** | **+0.0068** |

#### Confusion Matrix (`candidate_002` / `candidate_003` `weighted_multiclass_ensemble`, Test Set)
*(Rows = True, Columns = Predicted: `NORMAL, DOS_DDOS, PORT_SCAN, BRUTE_FORCE, BOTNET, WEB_ATTACK`)*

| True \ Pred | `NORMAL` | `DOS_DDOS` | `PORT_SCAN` | `BRUTE_FORCE` | `BOTNET` | `WEB_ATTACK` |
|---|---:|---:|---:|---:|---:|---:|
| `NORMAL` | 274,536 | 81 | 1 | 10 | 236 | 13 |
| `DOS_DDOS` | 4,803 | 43,347 | 0 | 3 | 0 | 24 |
| `PORT_SCAN` | 36 | 14 | 959 | 0 | 0 | 0 |
| `BRUTE_FORCE` | 1 | 0 | 0 | 1,311 | 0 | 1 |
| `BOTNET` | 200 | 0 | 0 | 0 | 0 | 0 |
| `WEB_ATTACK` | 14 | 4 | 0 | 1 | 0 | 233 |

---

## 4. `BOTNET` Recovery Investigation (Root Cause Confirmed)

A targeted `train`+`val` experiment tested uncalibrated XGBoost (balanced sample weights and natural priors), `isotonic` XGBoost, and deeper `isotonic` RF (`max_depth=24, min_samples_leaf=1`): **all four configurations scored `0.0000` F1 on `val` `BOTNET`** (`PR-AUC` reached `0.1294` for deeper RF vs. `0.0342` in `candidate_001`).

Inspecting the actual feature medians of `BOTNET` in `train` (`n=1,158`) vs `val` (`n=248`) revealed **intra-day temporal phase drift** in `Friday-WorkingHours-Morning.pcap_ISCX.csv`:

| Feature | `BOTNET` Train (earliest 70%) | `BOTNET` Val (middle 15%) | `NORMAL` Val |
|---|---:|---:|---:|
| `flow_duration_ms` | **66.36 ms** | **1,003.36 ms** | 61.05 ms |
| `total_fwd_bytes` | **207.0 B** | **0.0 B** | 76.0 B |
| `total_bwd_bytes` | **134.0 B** | **18.0 B** | 186.0 B |
| `flow_bytes_per_sec` | **5,319.02 B/s** | **17.94 B/s** | 3,975.28 B/s |
| `packet_len_max` | **195.0 B** | **6.0 B** | 114.0 B |
| `down_up_ratio` | **0.65** | **18.00** | 2.07 |

**Explanation:** Earlier `Friday-Morning` ARES botnet flows are active C2 exchanges (`~207 B` fwd, `~66 ms`), whereas later `val`/`test` flows are slow 1-second periodic zero-payload keepalive beacons (`0 B` fwd, `18 B` bwd, `1,003 ms`). Under strict chronological splitting, `100%` of the active phase landed in `train` and `100%` of the keepalive phase landed in `val`/`test`. Per project integrity rules, we did **not** shuffle `BOTNET` across time just to inflate metrics.

---

## 5. External Validation Comparison (CSE-CIC-IDS2018, `N = 2,003,853`)

| Candidate | `thr` | Ens Binary P / R / F1 | Ens Binary FPR (FP/1k) | RF Binary P / R / F1 | XGB Binary P / R / F1 | DE Benign `MALICIOUS` FPR | DE Benign Routed Review/OOD |
|---|---:|---|---|---|---:|---:|---:|
| `candidate_001` | 0.15 | 0.243 / 0.999 / 0.391 | 52.58% (`525.81/1k`) | 0.226 / 1.000 / 0.369 | 0.277 / 0.959 / 0.429 | 13.82% | 48.25% |
| `candidate_002` | 0.66 | 0.511 / 0.034 / 0.065 | **0.56% (`5.56/1k`)** | 0.511 / 0.030 / 0.057 | 0.504 / 0.065 / 0.116 | **0.38%** | 43.15% |
| `candidate_003` | 0.41 | 0.092 / 0.144 / 0.112 | 24.06% (`240.61/1k`) | **0.469 / 0.569 / 0.514** | 0.074 / 0.118 / 0.091 | **0.99%** | **58.05%** |

### Key Cross-Dataset Findings
1. **RF vs. XGBoost Shift Resilience:** On 2018 (`Feature 28 = 1.0` degraded parity, `PSI = 11.54`), **`rf_binary`** (`ROC-AUC = 0.7921`, `PR-AUC = 0.5301`, `F1 = 0.5140` at `thr=0.41`) generalized substantially better than **`xgb_binary`** (`ROC-AUC = 0.6880`, `PR-AUC = 0.2352`, `F1 = 0.0912` at `thr=0.41`). Conversely, on 2018 multiclass `BOTNET`, `xgb_multiclass` achieved `98.62%` recall (`F1 = 0.6754`) while `rf_multiclass` scored `0.00%`.
2. **`DecisionEngine` Protection:** At `thr = 0.41` (`candidate_003`), `DecisionEngine` kept 2018 benign `MALICIOUS` FPR at **`0.99%`** (`9.86 FP/1k`) by routing **`58.05%`** of shifted benign flows to `UNCERTAIN_REVIEW` / `UNKNOWN_OOD` when RF and XGBoost disagreed.

---

## 6. Limitations & Recommendations

1. **Recommended Production Candidate (Offline CSV Benchmark):** **`models/v2/candidate_003`** (`bundle_version = "2.0.0-cic2017-opt-003"`) is the strongest balanced bundle: passes all 3 binary targets (`98.70%` precision, `0.228%` FPR / `2.28 FP/1k`, `93.33%` recall), improves multiclass calibration (`Brier=0.0128`, `ECE=0.0153`), and achieves `0.10%` `DecisionEngine` benign `MALICIOUS` FPR.
2. **Live Traffic Parity (`NOT VERIFIED`):** All candidates were trained on CIC-IDS2017 `TrafficLabelling` CSVs (`l4_payload_only` bytes). Before live deployment, replay raw CIC-IDS2017/2018 `.pcap` files through `data_pipeline.feature_engineering.extract_raw_flows_from_pcap()` (`l3_ip_total`) to eliminate L4-payload vs. L3-IP-header skew.
3. **Botnet & Cross-Environment Generalization:** Single-day ARES keepalives and cross-year `BRUTE_FORCE` shifts cannot be solved by threshold tuning alone; multi-day/PCAP-replayed training data (or domain-adapted thresholds per deployment) is required.
4. **Reproducibility:**
   - `candidate_002` training: `TrainingPipeline` on `prepared/cic2017_v1` (`1,634.5s` trainer fit, `1,383.5 MB` peak RAM, `43.71 MB` bundle).
   - `candidate_003` policy export: `ThresholdOptimizer(ThresholdOptimizationConfig(objective="recall_with_max_fpr", target_max_fpr=0.002))` on `prepared/cic2017_v1/val.npz`.
   - External eval: `.venv/bin/python scripts/evaluate_models.py models/v2/candidate_003 prepared/cse_cic_ids2018_v1/external_val.npz --split-name cse_cic_ids2018_3day`
