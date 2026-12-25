# NetSentinel AI 2.0 — Binary Calibration & Threshold Governance Report (M10)

> **Milestone**: M10 — Generalization, Calibration and Cold-Start Robustness  
> **Classification**: **VERIFIED** (Experimental comparison on validation data only; `candidate_003` & `candidate_004` preserved; versioned bundle `candidate_005_cse2018_l3_cal` exported and tested post-lock)

---

## 1. Root Cause of `candidate_004` `rf_binary` Fallback (`method='none'`)

Inspection of `D:\NetSentinelDatasets\models\v2\candidate_004_cse2018_l3_dos\calibration_report.json` showed that `training/calibration.py` (`evaluate_calibration_methods`) *did* test `("none", "sigmoid", "isotonic")` on `rf_binary` using `CalibratedClassifierCV(cv=3)` on `X_train`:
- `none`: Brier = `0.001169`, ECE = `0.002373`
- `sigmoid (cv=3)`: Brier = `0.006878`, ECE = `0.037151` (`delta = +0.005709 > 0.005`)
- `isotonic (cv=3)`: Brier = `0.006361`, ECE = `0.033027` (`delta = +0.005192 > 0.005`)

Because `CalibratedClassifierCV(cv=3)` shrank internal tree folds (`2/3` of `X_train`) and averaged three out-of-fold sigmoid/isotonic curves whose variance increased chronological validation ECE (`0.0024 -> 0.0331–0.0372`), `evaluate_calibration_methods()` rejected calibrated RF in favor of raw `rf_binary` (`none`).

---

## 2. Reproducible Calibration Experiment (Validation-Only Split, Zero Test Leakage)

To calibrate **without touching `test.npz` or any test PCAP**, we added `fit_prefit_calibrated_classifier()` (`sklearn.frozen.FrozenEstimator`) in `training/calibration.py` and split `D:\NetSentinelDatasets\prepared\cse2018_l3_v2\val.npz` (`11,385` rows) cleanly within strata into:
- **`val_cal`** (`n = 5,696`, positive rate `0.732268`) — used strictly to fit held-out `sigmoid` / `isotonic` post-hoc calibrators on the frozen full-`train` Random Forest (`n_estimators=140, max_depth=22, min_samples_leaf=2, min_samples_split=4, class_weight='balanced_subsample'`).
- **`val_eval`** (`n = 5,689`, positive rate `0.732466`) — used strictly to benchmark calibration & select operating thresholds.

### 2.1 `val_eval` Comparison Across All 5 Methods (`n = 5,689`, 10 Bins)

| Method | Brier Score | ECE | Log Loss | ROC-AUC | PR-AUC | `thr=0.22` (Rec / FPR / Prec) | `thr=0.35` (Rec / FPR / Prec) |
|---|---:|---:|---:|---:|---:|---|---|
| `rf_uncalibrated_none` | 0.001110 | 0.002281 | 0.003541 | **0.999995** | **0.999998** | 0.99976 / 0.001314 / 0.99952 | 0.99952 / 0.001314 / 0.99952 |
| `rf_cv3_sigmoid` | 0.006820 | 0.036766 | 0.044506 | 0.999979 | 0.999992 | 1.00000 / **0.057819** / 0.97932 | 0.99712 / 0.001314 / 0.99952 |
| `rf_cv3_isotonic` | 0.006358 | 0.033136 | 0.040933 | 0.999985 | 0.999993 | 0.99688 / 0.003285 / 0.99880 | 0.99592 / 0.000657 / 0.99976 |
| `rf_prefit_sigmoid` | 0.001023 | 0.003818 | **0.004985** | **0.999995** | **0.999998** | 1.00000 / 0.006570 / 0.99761 | **1.00000** / 0.003285 / 0.99880 |
| **`rf_prefit_isotonic`** | **0.000397** | **0.000507** | 0.005880 | 0.999342 | 0.999520 | **1.00000** / **0.001314** / **0.99952** | **1.00000** / **0.001314** / **0.99952** |

### 2.2 Selected Method Reliability Bins (`rf_prefit_isotonic` on `val_eval`)

| Bin | Interval | Count | Mean Predicted Prob | Empirical Positive Rate | Absolute Gap |
|---|---|---:|---:|---:|---:|
| 0 | `[0.0, 0.1)` | 1,520 | 0.0000 | 0.0000 | **0.0000** |
| 5 | `[0.5, 0.6)` | 1 | 0.5671 | 1.0000 | 0.4329 |
| 8 | `[0.8, 0.9)` | 4 | 0.8750 | 1.0000 | 0.1250 |
| 9 | `[0.9, 1.0]` | 4,164 | 1.0000 | 0.9995 | **0.0005** |

*Non-empty bins shown (`bins 1–4, 6–7` contain `0` rows due to sharp monotonic separation on `val_eval`).*

---

## 3. Validation-Only Threshold Governance & Versioned Candidate 005 (`2.0.0-cse2018-l3-cal-005`)

Sweeping `DecisionEngine` thresholds on `val_eval` (`n=5,689`) with calibrated `rf_prefit_isotonic` paired with `c004`'s calibrated `xgb_binary`, `rf_multiclass`, `xgb_multiclass`, `isolation_forest`, and `ood_stats`:

| `attack_threshold` | `mc_attack_threshold` | `val_eval` FP | `val_eval` FPR | Precision | Recall | Slowloris Recall | Uncertain Positives |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0.20 | 0.26 | 1 | 0.000657 | 0.999759 | 0.99616 | 1.000 | 13 |
| 0.22 | 0.26 | 1 | 0.000657 | 0.999759 | 0.99616 | 1.000 | 13 |
| 0.25 | 0.29 | 1 | 0.000657 | 0.999759 | 0.99616 | 1.000 | 13 |
| 0.30 | 0.34 | 1 | 0.000657 | 0.999759 | 0.99616 | 1.000 | 13 |
| **0.35 (Selected)** | **0.39** | **1** | **0.000657** | **0.999759** | **0.99616** | **1.000** | **13** |
| 0.40 | 0.44 | 1 | 0.000657 | 0.999759 | 0.99592 | 1.000 | 14 |
| 0.50 | 0.54 | 1 | 0.000657 | 0.999759 | 0.99568 | 1.000 | 15 |

### 3.1 Post-Lock Evaluation: Did Calibration + Threshold Governance Improve Real Traffic?

Exported separately to `D:\NetSentinelDatasets\models\v2\candidate_005_cse2018_l3_cal` (`manifest SHA-256 prefix 071d599e896f0d78`, checksums verified) and evaluated post-lock vs `candidate_004`:

| Dataset / Scenario | Metric | `c004` (`none`, `thr=0.22`) | **`c005` (`prefit_isotonic`, `thr=0.35`)** | Finding (No blind assumption!) |
|---|---|---:|---:|---|
| **`v2/test.npz`** (`11,383`) | `FP` / `op_FPR` | 11 / 0.003612 | **3 / 0.000985** (`3.67x` fewer) | Clear FP & Brier (`0.0410 -> 0.0325`) win |
| **`v2/test.npz`** | `op_R` / `op_F1` / `Slowloris op_R` | **0.9391 / 0.9679 / 0.5902** | 0.9228 / 0.9597 / 0.4781 | **Trade-off**: `-11.21 pp` Slowloris (`-> UNCERTAIN_REVIEW`) |
| **`normal_preattack_26a`** (`3,032`) | `FP` / `op_FPR` | 6 / 0.001979 | **2 / 0.000660** (`3.00x` fewer) | Significant reduction on clean host traffic |
| **`botnet_host_29`** (`39,898`) | `FP` / `op_FPR` / `op_R` | 26 / 0.002575 / **0.998624** | **9 / 0.000891** / 0.998356 (`2.89x` fewer) | Cuts `26 -> 9` FPs while keeping `99.84%` BOTNET recall |
| **`web_attack_28`** (`3,556`) | `FP` / `op_R` / `op_F1` | 10 / **0.9444 / 0.9595** | **7** / 0.7391 / 0.8418 | **Warning**: `thr=0.35` moves `85` borderline Web flows to `UNCERTAIN_REVIEW` |
| **`dos_25_full`** (`57,201`) | `FP` / `op_FPR` / `op_R` | 7 / 0.003393 / **0.847111** | **5 / 0.002424** / 0.841960 | `op_P = 0.999892`, minor `-0.51 pp` recall delta |
| **`infiltration_ood_13`** (`50,518`) | `FP` / Missed OOD as Normal | 1 / `0 / 21` | **0 / `0 / 21`** | Zero false malicious confirmations |

**Conclusion**: Holding out `val_cal` with `FrozenEstimator` (`prefit_isotonic`) genuinely fixes `rf_binary` calibration (`ECE 0.00228 -> 0.00051` on `val_eval`) and cuts real-world FPs `2.9–3.7x`. However, raising `attack_threshold` aggressively from `0.22` to `0.35` suppresses borderline `WEB_ATTACK` (`94.4% -> 73.9%`) and `Slowloris` (`59.0% -> 47.8%`) into `UNCERTAIN_REVIEW`. Therefore `ModelManager` defaults remain untouched and threshold operating points remain profile-dependent (`0.25–0.30` balanced vs `0.35` low-FPR alert profile).
