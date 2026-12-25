# NetSentinel AI 2.0 — Model Selection Matrix (M9)

> **Milestone**: M9 — Model Selection, Generalization and Operational Readiness  
> **Evaluated Candidates**: `candidate_003_cse2018_l3` (`2.0.0-cse2018-l3-003`) vs. `candidate_004_cse2018_l3_dos` (`2.0.0-cse2018-l3-dos-004`)  
> **Recommendation**: **C. Candidate-specific selection based on deployment profile** (Controlled Local Staging / Research Pilot only; see operational caveats below)

---

## 1. Bundle Provenance, Integrity & Calibration Governance

| Dimension | `candidate_003_cse2018_l3` (`c003`) | `candidate_004_cse2018_l3_dos` (`c004`) | Governance Note |
|---|---|---|---|
| **Artifact Path** | `D:\NetSentinelDatasets\models\v2\candidate_003_cse2018_l3` | `D:\NetSentinelDatasets\models\v2\candidate_004_cse2018_l3_dos` | Stored outside Git |
| **Bundle Version** | `2.0.0-cse2018-l3-003` | `2.0.0-cse2018-l3-dos-004` | Validated via `ModelManager.load_bundle(..., strict_feature_parity=True)` |
| **Schema Version & Hash** | `2.0.0` (`6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`) | `2.0.0` (`6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`) | Exact 28-feature L3 contract match |
| **Manifest SHA-256 (prefix)** | `cbc6e5f5e2b811a7` | `b8e8fab932996099` | All 6 bundle artifact hashes verified |
| **`rf_binary` Calibration** | **Calibrated** (`isotonic`, CV=3) | **Uncalibrated** (`uncalibrated_fallback`, `requested_method=none`) | **c004 calibration defect** |
| **`xgb_binary` Calibration** | Calibrated (`sigmoid`, CV=3) | Calibrated (`isotonic`, CV=3) | Both calibrated |
| **`rf_multiclass` / `xgb_multiclass`** | Calibrated (`isotonic`, CV=3) | Calibrated (`isotonic`, CV=3) | Both calibrated |
| **Policy Thresholds (`attack` / `mc_attack` / `review`)** | `0.30` / `0.36` / `0.15` | `0.22` / `0.26` / `0.15` | c004 uses lower attack threshold |
| **`anomaly_score_threshold`** | `0.5932` | `0.5285` | Lower on c004 |
| **Auto-discovery (`ModelManager.discover_bundles`)** | Prioritized (`candidate_003` in `preferred_order`) | Not listed in `preferred_order` (`candidate_003`, `002`, `001` only) | Default CWD `models/v2` empty in Git |

---

## 2. Quantitative Side-by-Side Comparison (`c003` vs. `c004`)

### 2.1 Untouched Host-Disjoint Split (`cse2018_l3_v2\test.npz`, N = 11,383, `ctx=False`)

| Metric / Subgroup | `c003` | `c004` | Winner / Delta |
|---|---:|---:|---|
| **Overall Operational Precision** | 0.997707 | **0.998597** | `c004` (+0.0009) |
| **Overall Operational Recall** | 0.887023 | **0.939074** | `c004` (+0.0521) |
| **Overall Operational F1** | 0.939115 | **0.967921** | `c004` (+0.0288) |
| **Overall Conventional F1** *(excludes 1,519 / 604 abstains)* | 0.959834 | **0.982866** | `c004` (+0.0230) |
| **Overall Operational FPR** | 0.005583 (17 FP) | **0.003612 (11 FP)** | `c004` (-6 FPs) |
| **Benign Abstain Rate** (`n=3,045`) | 38.72% (1,179) | **11.76% (358)** | `c004` (3.3x cleaner) |
| **Binary ROC-AUC / PR-AUC** | **0.996648 / 0.998764** | 0.991266 / 0.996149 | `c003` marginally higher AUC |
| **Binary Brier Score** | 0.053716 | **0.041029** | `c004` better probability fit |
| **`DoS attacks-GoldenEye` (`n=4,134`) op_R / op_F1** | 0.999516 / 0.999758 (4,132) | **1.000000 / 1.000000 (4,134)** | Tied / `c004` |
| **`DoS attacks-Slowloris` (`n=1,186`) op_R / op_F1** | 0.223440 / 0.365265 (265) | **0.590219 / 0.742312 (700)** | **`c004`** (+36.68 pp recall) |
| **`Bot` (`n=2,976`) op_R / op_F1** | **0.997984 / 0.998991 (2,970)** | 0.996304 / 0.998149 (2,965) | Tied |
| **`Brute Force -Web` (`n=30`) op_R / exact_cls** | 0.566667 / **15** | **0.633333** / 14 | `c004` higher recall |
| **`FTP-BruteForce` (`n=12`) op_R** | 1.000000 (12) | 1.000000 (12) | Tied (tiny support `n=12`) |
| **`PORT_SCAN` (`support=0`)** | Unvalidated | Unvalidated | **Neither verified** |
| **Offline Batch Throughput / Latency p50 / p99** | 643.32 flows/s (1.51 / 2.38 ms) | **748.57 flows/s (1.31 / 2.06 ms)** | Comparable (~1.3–2.4 ms) |

### 2.2 Independent & Realistic PCAP Scenarios (`ctx=True`, identical warmup = 200)

| Scenario (PCAP Total Flows) | Metric | `c003` | `c004` | Interpretation |
|---|---|---:|---:|---|
| **`normal_preattack_26a`** (`3,032` Normal) | FP / `op_FPR` / `TN` | **0 / 0.0000%** / 1,991 | 6 / 0.1979% / **2,302** | `c003` zero-FP on clean host traffic |
| **`botnet_host_29`** (`39,898`: `29,801` Bot, `10,097` Norm) | `op_R` (`dir` / `inh`) | **0.998826** (14,883 / 14,883) | 0.998624 (14,880 / 14,880) | Both rely on SessionContext (~50% dir ML) |
| **`botnet_host_29`** Normal background | **FP / `op_FPR`** | **3 / 0.0297%** | 26 / 0.2575% | **`c004` 8.67x higher FP burden** (HTTP port 80 cluster) |
| **`web_attack_28`** (`3,556`: `414` Web, `3,142` Norm) | `op_R` / `op_F1` / FP | 0.905797 / 0.941029 / **8** | **0.944444 / 0.959509** / 10 | `c004` +3.86 pp recall; +2 FPs |
| **`dos_goldeneye_25`** (`40,558` GoldenEye) | `op_R` (`dir` / `inh`) | 0.818877 (27,770 / 5,442) | **0.818926** (27,772 / 5,442) | Identical GoldenEye performance |
| **`dos_slowloris_25`** (`14,580` Slowloris)* | `op_R` (`dir` / `inh`) | 0.135254 (1,938 / 34) | **0.925514** (13,306 / 188) | **`c004` fixes Slowloris gap** (*target IP seen in train) |
| **`dos_25` background** (`2,063` Normal) | **FP / `op_FPR`** | 32 / 1.5511% | **7 / 0.3393%** | **`c004` 4.57x fewer FPs** on victim PCAP |
| **`infiltration_ood_13`** (`50,497` Norm, `21` OOD) | **FP / `op_FPR` / Missed OOD (`NORMAL`)** | 80 / 0.1584% / **10 missed** | **1 / 0.0020% / 0 missed** | **`c004` 80x fewer FPs & zero missed OOD** |
| **`infiltration_ood_13`** Normal Anomaly Bursts | `UNUSUAL_BEHAVIOUR` count | 48,575 (96.2%) | 44,906 (88.9%) | **High baseline-drift alert storm on both** |

---

## 3. Selection Decision Rationale (Why Option C)

- **Why NOT A (`c003` universal default):** `c003` is operationally blind to **Slowloris** (`13.53%` on PCAP with `2,489` overconfident `NORMAL` misses; `22.34%` on held-out `v2/test`), drops `10 / 21` **Infiltration/OOD** flows straight into `NORMAL` with high confidence, produces **`80` FPs** on unseen enterprise host `.13` (`5.97%` conventional FPR) and **`32` FPs** on DoS background `.25`, and pushes **38.72% of `v2/test` benign flows** into noisy abstentions.
- **Why NOT B (`c004` unconditional default):** `c004` carries a **calibration/threshold governance defect** — `rf_binary` is marked `calibrated=false` (`uncalibrated_fallback`) and its attack threshold (`0.22`) increases clean-host HTTP port-80 false alarms **`8.67x`** on `botnet_host_29` (`26` vs `3` FPs) and introduces **`6` FPs** on `normal_preattack_26a` (where `c003` had `0`). It also still misses `256 / 1,186` unseen `v2/test` Slowloris flows (`op_R = 59.02%`) and lacks `PORT_SCAN` validation.
- **Selected Decision — C (Candidate-Specific Selection by Deployment Profile for Controlled Local Staging):**
  1. **Use `candidate_004_cse2018_l3_dos` for HTTP/L7 Attack & DoS-Exposed Profiles (Recommended Staging Default for Balanced Coverage):** Superior overall `v2/test` F1 (`0.9679` vs `0.9391`), `2.3–4.1x` stronger Slowloris detection (`59.02%` unseen `v2`, `92.55%` PCAP), stronger Web Attack recall (`94.44%`), `0/21` missed Infiltration OOD flows, `80x` fewer FPs on enterprise `.13` (`1` vs `80`), and `4.57x` fewer FPs on DoS victim `.25` (`7` vs `32`). *Trade-off:* accept higher clean HTTP port-80 false positives (`26` on `.29`, `6` on `26a`).
  2. **Use `candidate_003_cse2018_l3` ONLY for Low-Noise Clean-Host Baseline Pilots:** When minimizing false-positive interruptions on clean hosts (`0` FPs on `26a`, `3` FPs on `.29`) and strict end-to-end probability calibration (`isotonic`/`sigmoid` across all 4 estimators) matter more than Slowloris or SMB/OOD sensitivity.
- **Default Configuration Policy:** In accordance with M9 non-mutation rules, `ModelManager.discover_bundles()` was **not** modified during M9 (`preferred_order` remains `("candidate_003", "candidate_002", "candidate_001")`). Controlled staging operators wishing to run `c004` must point `model_bundle_dir` explicitly to `D:\NetSentinelDatasets\models\v2\candidate_004_cse2018_l3_dos`, while the recommended `candidate_005` retraining target combines `c004`'s Slowloris/DoS dataset with **calibrated `rf_binary`** + host-disjoint DoS/Slowloris splits + calibrated higher attack threshold (`>= 0.28–0.30`) + official `PORT_SCAN` PCAP acquisition.
