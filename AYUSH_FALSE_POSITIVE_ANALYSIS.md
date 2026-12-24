# NETSENTINEL AI 2.0 — Ayush's False-Positive & Error Analysis (`candidate_001`)

**Author:** Ayush (ML Model Training, Evaluation, Calibration & Threshold Optimization)  
**Date:** 2026-12-23  
**Bundle:** `models/v2/candidate_001`

---

## 1. Executive Summary

While `candidate_001` achieves `99.87%` binary ROC-AUC and `98.70%` attack recall on the untouched CIC-IDS2017 test set, it exhibits two concrete operational weaknesses:
1. **Elevated Binary False Positives (`4,234` FPs / `274,877` benign flows, `1.54%` FPR, `15.40 FP/1k`, `92.23%` precision):** Caused by `ThresholdOptimizationConfig(objective="recall_with_max_fpr", target_max_fpr=0.02)` selecting `attack_threshold = 0.15` — the lowest threshold under the `2%` FPR ceiling.
2. **Complete `BOTNET` Recall Collapse (`0 / 200` on test, `0 / 248` on val for ensemble):** Both binary and multiclass models assign `BOTNET` test flows high `NORMAL` probability (`median P(NORMAL) = 0.9705`), while `rf_multiclass` also misses `8,994 / 48,177` `DOS_DDOS` flows on test (`18.7%` FNR).

---

## 2. False-Positive Pattern Investigation (Benign Traffic)

Comparing test `NORMAL` true negatives (`n = 270,643`) against benign false positives at `thr = 0.15` (`n = 4,234`) and `thr = 0.50` (`n = 386`):

| Cohort | Count | TCP % | UDP % | Top `dst_port_bucket` Shares | Median `flow_duration_ms` | Median `total_fwd_bytes` | Median `src_unique_dst_ports_window` |
|---|---:|---:|---:|---|---:|---:|---:|
| `Benign_TN @ 0.15` | 270,643 | 49.8% | 50.1% | `0` (well-known): `91.1%` | 62.4 ms | 80.0 B | 4.0 |
| `Benign_FP @ 0.15` | 4,234 | **99.1%** | 0.0% | `0`: `58.7%`, `2` (ephemeral): `27.9%`, `1`: `13.4%` | **0.4 ms** | **6.0 B** | 8.0 |
| `Benign_FP @ 0.50` | 386 | **100.0%** | 0.0% | `2` (ephemeral): `50.3%`, `0`: `32.4%`, `1`: `17.4%` | **0.1 ms** | **6.0 B** | **22.0** |

### Root Cause of Benign False Positives
- **99.1%–100.0% of benign FPs are ultra-short TCP control/teardown flows** (`1–2` forward packets, `1` backward packet, `6` L4 payload bytes, `< 0.5 ms` duration) on registered/ephemeral ports with moderately elevated `src_unique_dst_ports_window` (`8–22`).
- Under `attack_threshold = 0.15`, any benign flow with even mild resemblance to a short TCP probe or DoS connection reset crosses the `0.15` cutoff.

---

## 3. Validation Threshold Trade-Off Analysis (`val` Split Only)

Evaluating the validation threshold sweep (`models/v2/candidate_001/threshold_sweep.json`, `326,526` flows, `275,278` benign):

| Binary Threshold | Val Precision | Val Recall | Val F1 | Val FPR | Val FP / 1k Benign | Operational Interpretation |
|---:|---:|---:|---:|---:|---:|---|
| `0.15` *(current `candidate_001`)* | 0.9232 | **0.9952** | 0.9578 | 0.01542 | 15.42 | Maximizes recall up to 2% FPR ceiling; too noisy (`15.4 FP/1k`, `<95%` precision). |
| `0.25` | 0.9746 | 0.9947 | 0.9846 | 0.00482 | 4.82 | Exceeds `95%` precision target while cutting FPs by **3.2×**. |
| `0.35` | 0.9846 | 0.9945 | 0.9895 | 0.00289 | 2.89 | Strong balance; `5.3×` fewer FPs than `0.15`. |
| `0.45` | 0.9922 | 0.9941 | 0.9932 | 0.00145 | 1.45 | `10.6×` fewer FPs with only `-0.11%` recall loss. |
| **`0.50`** *(recommended)* | **0.9945** | **0.9934** | **0.9939** | **0.00103** | **1.03** | **Peak F1 (`0.9939`), `15×` fewer FPs (`1.03 FP/1k`), `>99%` precision & recall.** |
| `0.60` | 0.9982 | 0.9864 | 0.9923 | 0.00033 | 0.33 | Ultra-low FP (`0.33/1k`), slight recall drop (`-0.88%`). |
| `0.65` | 0.9997 | 0.9785 | 0.9890 | 0.00005 | 0.05 | Near-zero FP; recall drops below `98%`. |

> [!TIP]
> **Actionable Policy Recommendation:** Switching `ThresholdOptimizationConfig.objective` from `recall_with_max_fpr` (`target_max_fpr=0.02`) to `f_beta_with_max_fpr` (`f_beta=0.5`, `target_max_fpr=0.005`) or `f1_with_max_fpr` (`target_max_fpr=0.005`) selects **`attack_threshold ≈ 0.50`** on validation data, reducing benign false positives by **~15×** (`15.42 → 1.03 FP/1k`) while retaining `99.34%` validation recall.

---

## 4. False-Negative & Rare-Class Analysis

### A. `BOTNET` Collapse (`0 / 200` Test Recall)
- **Observation on Test (`n = 200`):**
  - Binary ensemble probability quantiles on `BOTNET`: `p10 = 0.0194`, `p50 = 0.0201`, `p90 = 0.0271`, `p99 = 0.0844`.
  - Multiclass ensemble `P(BOTNET)` quantiles: `p10 = 0.0097`, `p50 = 0.0116`, `p90 = 0.0258`, `p99 = 0.0330` (while `P(NORMAL)` median = `0.9705`).
- **Root Causes:**
  1. **Severe class imbalance (`1,158` `BOTNET` vs `1,284,625` `NORMAL`, `0.076%` of train):** Under `CalibratedClassifierCV(method='sigmoid')`, Platt scaling fits a global logistic curve skewed by `NORMAL` dominance, compressing `BOTNET` probabilities below `0.04` (even when uncalibrated XGBoost scores higher on `val`, `max P(BOTNET) = 0.6004` vs RF `0.0008`).
  2. **Chronological intra-day shift:** Because `BOTNET` only appears in `Friday-WorkingHours-Morning`, the earliest 70% (`train`) and latest 15% (`test`) differ in C2 burst timing/port behaviour, and 28 flow-level features without payload/DNS/long-horizon periodicity make low-rate ARES keepalives resemble benign HTTPS flows.

### B. `DOS_DDOS` Multiclass Misses (`5,132 / 48,177` Test Flows Predicted `NORMAL`)
- `xgb_multiclass` achieves `93.90%` `DOS_DDOS` recall (`1,582` missed), whereas `rf_multiclass` (`max_depth=16`, `n_estimators=100`) drops to `81.33%` recall (`8,994` missed) on test despite `99.86%` on val.
- **Cause:** `rf_multiclass` (`max_depth=16`, `min_samples_leaf=4`) underfits late-day `DoS Hulk` / `DDoS` variations in the chronological test split, pulling the 50/50 ensemble down to `89.29%` recall.

### C. `DecisionEngine` Review Routing (`13.60%` Benign Routed to `UNCERTAIN_REVIEW` / `UNKNOWN_OOD`)
- Because `review_threshold = 0.14` and `ood_distance_threshold = 34.651`, `13.60%` of benign test flows are routed to `UNCERTAIN_REVIEW` or `UNKNOWN_OOD` rather than `NORMAL`. Raising `attack_threshold` to `~0.50` and `review_threshold` to `~0.25–0.30` will substantially reduce analyst review queue volume without suppressing genuine attacks.
