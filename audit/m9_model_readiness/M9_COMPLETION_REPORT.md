# NetSentinel AI 2.0 — M9 Model Selection, Generalization & Operational Readiness Completion Report

**Repository**: `Walterwhite10151/NetSentinelAI`  
**Base Branch / SHA**: `feature/martin-reliability-hardening` @ `e17168b18bde40fb145557fbaa10c40cf03999bc`  
**M9 Branch**: `feature/martin-model-readiness`  
**Implementation Commit SHA**: `0d7de2f7399788552dd336aeb0bdce4174603954`  
**`main` Branch Status**: Untouched at `7095b0f71714832cfb02b795c801f24abb4d3158` (not modified, not merged)  
**Audit Evidence JSON**: `D:\NetSentinelDatasets\models\v2\m9_model_readiness_audit.json`  
**Companion Documents**:
- [MODEL_SELECTION_MATRIX.md](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/audit/m9_model_readiness/MODEL_SELECTION_MATRIX.md)
- [KNOWN_LIMITATIONS.md](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/audit/m9_model_readiness/KNOWN_LIMITATIONS.md)

---

## 1. Phase Status Summary

| Phase | Scope | Status | Summary |
|---|---|---|---|
| **Phase 1** | Reproducible Model Comparison (`c003` vs `c004`) | **Verified** | Full head-to-head comparison on identical `v2/test.npz` (`11,383`) & all 5 independent PCAPs with strict N-flow conservation |
| **Phase 2** | Close M8 `57,201`-Flow DoS Denominator Gap | **Verified** | Reconciled all `57,201` flows (`40,558` GoldenEye + `14,580` Slowloris + `2,063` Normal, `0` excluded) separately for `c003` and `c004` |
| **Phase 3** | Generalization & FP/FN Cluster Analysis | **Partially verified** | Full FP/FN & overconfidence clusters across 5 PCAPs; `PORT_SCAN` (`support=0`) and cross-dataset CIC-IDS2017 remain **Blocked by unavailable data or hardware** |
| **Phase 4** | Queue Overflow, Recovery & Concurrency | **Verified** | Explained M8 `10,912`-flow drop, hardened `active_overload` vs `recovered_since_overflow` + safe `acknowledge_degraded_state()`, collector-drop warning surfacing, and concurrent counter conservation |
| **Phase 5** | Evidence-Based Model Selection Decision | **Verified** | Recommends **Option C** (candidate-specific by deployment profile) for controlled local staging; identifies `c004` `rf_binary` calibration defect & `c003` Slowloris/OOD blind spots |
| **Phase 6** | Release Readiness Audit (4 Startup Modes) | **Partially verified** | All 4 startup/failure modes, passive-only enforcement, and MAC identity separation verified programmatically; real privileged host NIC capture & live Streamlit browser UI remain **Blocked by unavailable data or hardware** / **Not verified** |
| **Phase 7** | Regression Tests, Full Suite & Reports | **Verified** | `156 passed, 1 warning` in `pytest`, `pip check` clean, standalone imports clean |

---

## 2. Phase 1 — Reproducible Model Comparison (`c003` vs. `c004`)

Both bundles satisfy exact schema `2.0.0` (`CANONICAL_SCHEMA_HASH = 6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`), all 28 L3-parity features, and SHA-256 manifest verification (`verify_checksums=True`, `strict_feature_parity=True`):
- `candidate_003_cse2018_l3`: `D:\NetSentinelDatasets\models\v2\candidate_003_cse2018_l3` (`bundle_version = 2.0.0-cse2018-l3-003`, manifest SHA-256 prefix `cbc6e5f5e2b811a7`)
- `candidate_004_cse2018_l3_dos`: `D:\NetSentinelDatasets\models\v2\candidate_004_cse2018_l3_dos` (`bundle_version = 2.0.0-cse2018-l3-dos-004`, manifest SHA-256 prefix `b8e8fab932996099`)

### 2.1 Untouched Host-Disjoint Split (`D:\NetSentinelDatasets\prepared\cse2018_l3_v2\test.npz`, N = 11,383, `ctx=False`)

**Ground-truth distribution**: `Benign=3,045`, `DoS attacks-GoldenEye=4,134`, `DoS attacks-Slowloris=1,186`, `Bot=2,976`, `Brute Force -Web=30`, `FTP-BruteForce=12`, `PORT_SCAN=0`, `excluded=0`.

| Model | TP (All Dir) | FP | FN (`NORMAL`) | Positive Abstain (`Unc/OOD/Unu`) | TN | Negative Abstain (`Unc/OOD/Unu`) | `op_P` | `op_R` | `op_F1` | `conv_F1` | `op_FPR` | `ROC-AUC` | `PR-AUC` | `Brier` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`c003`** | 7,396 | 17 | 602 | 340 (`132/176/32`) | 1,849 | 1,179 (`55/250/874`) | 0.997707 | 0.887023 | 0.939115 | 0.959834 | 0.005583 | **0.996648** | **0.998764** | 0.053716 |
| **`c004`** | **7,830** | **11** | **262** | **246** (`241/5/0`) | **2,676** | **358** (`103/243/12`) | **0.998597** | **0.939074** | **0.967921** | **0.982866** | **0.003612** | 0.991266 | 0.996149 | **0.041029** |

Per-subattack operational metrics on `v2/test.npz`:
- **`DoS attacks-GoldenEye` (`n=4,134`)**: `c003`: `TP=4,132, OOD=2, op_R=0.999516, op_F1=0.999758` | `c004`: `TP=4,134, op_R=1.000000, op_F1=1.000000`
- **`DoS attacks-Slowloris` (`n=1,186`)**: `c003`: `TP=265, FN_norm=596, Abstain=325, op_R=0.223440, op_F1=0.365265, exact_cls=119` | `c004`: `TP=700, FN_norm=256, Abstain=230, op_R=0.590219, op_F1=0.742312, exact_cls=562`
- **`Bot` (`n=2,976`)**: `c003`: `TP=2,970, FN_norm=6, op_R=0.997984, exact_cls=2,967` | `c004`: `TP=2,965, FN_norm=6, Abstain=5, op_R=0.996304, exact_cls=2,935`
- **`Brute Force -Web` (`n=30`)**: `c003`: `TP=17, Abstain=13, op_R=0.566667, exact_cls=15` | `c004`: `TP=19, Abstain=11, op_R=0.633333, exact_cls=14`
- **`FTP-BruteForce` (`n=12`)**: `c003`: `12/12` | `c004`: `12/12`

Overconfident benign `P(Mal)>=0.90`: `0` on both `c003` and `c004`. Overconfident attack misses (`P(Mal)<=0.10`): `425` on `c003` vs `262` on `c004`.

---

## 3. Phase 2 — Complete `57,201`-Flow Reconciliation of M8 DoS PCAP

**Source PCAP**: `D:\NetSentinelDatasets\CSE-CIC-IDS2018\pcaps\Thursday-15-02-2018_UCAP172.31.69.25.pcap`  
**Total Flows Parsed**: **`57,201`** (`0` flows rejected at preprocessing; `0` IP overlap between attacker hosts):
- `DOS_GOLDENEYE` (`18.219.211.138`): **`40,558`**
- `DOS_SLOWLORIS` (`18.217.165.70`): **`14,580`** (`40,558 + 14,580 = 55,138`, matching M8's positive attack denominator)
- **`NORMAL` background flows (the `2,063` gap)**: **`2,063`** (`55,138 + 2,063 = 57,201`)

### 3.1 Accounting of All `57,201` Flows (Strict Flow Conservation)

| Run (`Candidate` & Context) | Pos (`55,138`): `TP_dir` | `TP_inh` | `FN_norm` | `Unc+` | `OOD+` | `Unu+` | Neg (`2,063`): `TN_dir` | `TN_inh` | **`FP`** | `Unc-` | `OOD-` | `Unu-` | `op_R` | `dir_ML_R` | `op_F1` | `op_FPR` | `conv_R` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`c003 ctx=False`** | 29,708 | 0 | 2,666 | 19,846 | 2,886 | 32 | 1,399 | 0 | 19 | 434 | 10 | 201 | 0.538794 | 0.538794 | 0.700124 | 0.009210 | 0.917650 |
| **`c003 ctx=True`** | 29,708 | 5,476 | 3,192 | 13,810 | 2,910 | 42 | 1,376 | 429 | 32 | 36 | 10 | 180 | 0.638108 | 0.538794 | 0.778803 | 0.015511 | 0.916823 |
| **`c004 ctx=False`** | 41,078 | 0 | 257 | 13,803 | 0 | 0 | 1,412 | 0 | **7** | 510 | 17 | 117 | 0.745003 | 0.745003 | 0.853808 | **0.003393** | **0.993783** |
| **`c004 ctx=True`** | **41,078** | **5,630** | **771** | **7,659** | **0** | **0** | 1,398 | 382 | **7** | 125 | 30 | 121 | **0.847111** | **0.745003** | **0.917165** | **0.003393** | 0.983761 |

*Exact sum verification for all 4 rows*: `(TP_dir + TP_inh + FN_norm + Unc+ + OOD+ + Unu+) == 55,138` and `(TN_dir + TN_inh + FP + Unc- + OOD- + Unu-) == 2,063`; total = **`57,201`**.

### 3.2 Exact Breakdown of the `2,063` Normal Flows (`ctx=True`)

- **`c003_ctx_true` (`2,063` Normal)**: `1,270` `NORMAL|direct_ml|verified_syn`, `429` `NORMAL|session_context_inherited|unverified_midstream`, `170` `UNUSUAL_BEHAVIOUR|direct_ml|unverified_stateless`, `54` `NORMAL|direct_ml|unverified_stateless`, `19` `NORMAL|direct_ml|unverified_midstream`, `19` `MALICIOUS|direct_ml|verified_syn` (13 port-443, 2 port-23, 1 port-80, etc.), `13` `MALICIOUS|session_context_inherited|unverified_midstream` (port-443), `18` `NORMAL|direct_ml|verified_udp_client`, `16` `UNCERTAIN_REVIEW|direct_ml|verified_syn`, `15` `NORMAL|direct_ml|verified_synack_reversed`, `10` `UNCERTAIN_REVIEW|session_context_inherited|unverified_midstream`, `10` `UNUSUAL_BEHAVIOUR|direct_ml|unverified_midstream`, `10` `UNKNOWN_OOD`. (`TN=1,805, FP=32, Abstain=226, Total=2,063`).
- **`c004_ctx_true` (`2,063` Normal)**: `1,207` `NORMAL|direct_ml|verified_syn`, `382` `NORMAL|session_context_inherited|unverified_midstream`, `143` `NORMAL|direct_ml|unverified_stateless`, `80` `UNUSUAL_BEHAVIOUR|direct_ml|unverified_stateless`, `57` `UNCERTAIN_REVIEW|direct_ml|verified_syn`, `53` `UNCERTAIN_REVIEW|session_context_inherited|unverified_midstream`, `29` `UNUSUAL_BEHAVIOUR|direct_ml|verified_syn`, `18` `NORMAL|direct_ml|verified_udp_client`, `15` `NORMAL|direct_ml|unverified_midstream`, `15` `NORMAL|direct_ml|verified_synack_reversed`, `13` `UNKNOWN_OOD|direct_ml|verified_syn`, `13` `UNKNOWN_OOD|session_context_inherited|unverified_midstream`, `15` missing-context `UNCERTAIN_REVIEW`, `12` remaining `UNUSUAL_BEHAVIOUR`/`UNKNOWN_OOD`, `7` `MALICIOUS|direct_ml` (`2` port-23 `verified_syn`, `2` port-22 `unverified_midstream`, `3` single ephemeral `BRUTE_FORCE`). (`TN=1,780, FP=7, Abstain=276, Total=2,063`).

### 3.3 Separate Subgroup Reporting: `GoldenEye` (`40,558`) vs. `Slowloris` (`14,580`)

| Subgroup | Candidate (`ctx=True`) | `n` | Direct ML TP | Inherited TP | `op_R` | `dir_ML_R` | `FN_norm` | `Uncertain` | `OOD` / `Unu` | Exact Class Matches | `P(Norm)>=0.90` Overconf. FN |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **GoldenEye** | `c003` (`ctx=False` / `True`) | 40,558 | 27,770 | 0 / 5,442 | 0.684698 / **0.818877** | 0.684698 | 0 | 12,786 / 7,344 | 2 / 0 | 27,770 / 33,212 | 0 |
| **GoldenEye** | `c004` (`ctx=False` / `True`) | 40,558 | **27,772** | 0 / 5,442 | 0.684748 / **0.818926** | 0.684748 | 0 | 12,786 / 7,344 | 0 / 0 | 27,772 / 33,214 | 0 |
| **Slowloris** | `c003` (`ctx=False` / `True`) | 14,580 | 1,938 | 0 / 34 | 0.132922 / **0.135254** | 0.132922 | 2,666 / 3,192 | 7,060 / 6,466 | 2,916 / 2,950 | 1,767 / 1,791 | **2,489** |
| **Slowloris** | `c004` (`ctx=False` / `True`) | 14,580 | **13,306** | 0 / 188 | 0.912620 / **0.925514** | 0.912620 | 257 / 771 | 1,017 / 315 | 0 / 0 | 13,167 / 13,195 | **257 / 771** |

*Important generalization caveat*: `dos_25` shares victim host `172.31.69.25` with `c004`'s Slowloris training pool (using disjoint temporal/split windows), whereas `c004`'s true generalization improvement on unseen flows is reflected in `v2/test.npz` (`op_R` rose from `22.34%` to `59.02%`). Meanwhile, `c003`'s `Slowloris` miss cluster concentrated on 3-packet TCP port-80 `verified_syn` flows (`2,231` flows) predicted `NORMAL` with `P(Normal) >= 0.90`.

---

## 4. Phase 3 — Independent Scenarios & False-Positive / False-Negative Analysis

| Scenario | Candidate | Total | TP (`dir` + `inh`) | FP | `FN_norm` | `Pos Abst.` | `TN` | `Neg Abst.` | `op_R` | `dir_R` | `op_F1` | `op_FPR` | Overconf `FP>=0.9` | Overconf `FN>=0.9` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`normal_preattack_26a`** | `c003` | 3,032 | — | **0** | — | — | 1,991 | 1,041 (`39/387/615`) | — | — | — | **0.000000** | 0 | 0 |
| **`normal_preattack_26a`** | `c004` | 3,032 | — | 6 | — | — | **2,302** | 724 (`126/385/213`) | — | — | — | 0.001979 | 0 (`max=0.5453`) | 0 |
| **`botnet_host_29` (`ctx=False`)** | `c003` | 39,898 | 14,883 (`dir`) | **2** | 14,917 | 1 (`OOD`) | 4,891 | 5,204 | 0.499413 | 0.499413 | 0.666115 | **0.000198** | 0 | 14,917 |
| **`botnet_host_29` (`ctx=False`)** | `c004` | 39,898 | 14,880 (`dir`) | 17 | **33** | 14,888 (`Unc`) | **7,139** | 2,941 | 0.499312 | 0.499312 | 0.665802 | 0.001684 | 0 | **33** |
| **`botnet_host_29` (`ctx=True`)** | `c003` | 39,898 | **29,766** (`14,883+14,883`) | **3** | 33 | 2 | 5,694 | 4,400 | **0.998826** | 0.499413 | **0.999362** | **0.000297** | 0 | 33 |
| **`botnet_host_29` (`ctx=True`)** | `c004` | 39,898 | 29,760 (`14,880+14,880`) | 26 | 33 | 8 | **6,908** | 3,163 | 0.998624 | 0.499312 | 0.998875 | 0.002575 | 0 (`max=0.8052`) | 33 |
| **`web_attack_28`** | `c003` | 3,556 | 375 (`188+187`) | **8** | 0 | 39 | **1,786** | 1,348 | 0.905797 | 0.454106 | 0.941029 | **0.002546** | 0 (`max=0.7272`) | 0 |
| **`web_attack_28`** | `c004` | 3,556 | **391** (`197+194`) | 10 | 0 | **23** | 1,654 | 1,478 | **0.944444** | **0.475845** | **0.959509** | 0.003183 | 0 (`max=0.7393`) | 0 |
| **`infiltration_ood_13`** | `c003` | 50,518 | — | 80 | — | (`2 OOD,9 Unu,10 Norm`)* | 1,261 | 49,156 (`164/417/48,575`) | — | — | — | 0.001584 | 0 (`max=0.6594`) | **10** |
| **`infiltration_ood_13`** | `c004` | 50,518 | — | **1** | — | (`9 OOD,12 Unc,0 Norm`)* | **5,070** | 45,426 (`196/324/44,906`) | — | — | — | **0.000020** | 0 (`max=0.2239`) | **0** |

*Note on `infiltration_ood_13`*: `21` Infiltration flows are ground-truth `UNKNOWN_OOD`. Neither candidate produced any false `MALICIOUS` confirmation (`MalOnOOD = 0`, `NonMalOnOOD = 21`). However, `c003` misclassified `10 / 21` (TCP port `51040` `unverified_midstream`) as overconfident `NORMAL`, whereas `c004` flagged `0 / 21` as `NORMAL` (`9 UNKNOWN_OOD`, `12 UNCERTAIN_REVIEW`).

### Key FP / FN & Distribution-Shift Cluster Findings
1. **Unseen enterprise subnet cold-start (`infiltration_ood_13`)**: `88.9%` (`44,906` on `c004`) to `96.2%` (`48,575` on `c003`) of benign flows triggered `UNUSUAL_BEHAVIOUR` (`local_drift_z_threshold = 3.5`), alongside `80` `MALICIOUS` FPs on `c003` clustered on TCP port `1` (`39` FPs), SMB port `135` (`15`), and SSH port `22` (`13`).
2. **`c004` HTTP Port-80 FP Cluster**: Lower `attack_threshold=0.22` + uncalibrated `rf_binary` triggered `19` HTTP port-80 `UNKNOWN_ATTACK` FPs (`13` direct + `6` session-inherited) on `botnet_host_29` Normal flows and `5` HTTP/HTTPS FPs on `normal_preattack_26a`.
3. **Common `botnet_host_29` FN Cluster (33 flows)**: Identical on both `c003` and `c004` — `33` short `1-fwd / 1-bwd` TCP `8080` `verified_syn` flows classified as overconfident `NORMAL`.

---

## 5. Phase 4 — Queue Overflow, Degraded Warning Lifecycle & Resource Reliability

### 5.1 Root Cause of M8's `10,912` Burst Drops & Dashboard Visibility
- **M8 Burst Overflow Cause**: In M8's `burst_overflow_load` profile (`12,000` flows submitted in `188` tight-loop batches of `64` into `max_pending_batches = 16`), submission took ~50 ms while single-worker RF+XGB+IF inference sustained `221.25 flows/s` (`~4.918s` wall), causing batches `18..188` (`171` batches = `10,912` flows) to hit `queue.Full` and drop. By contrast, paced `normal_load` (`3,032` flows, `20ms` pacing, `212.43 flows/s`) and buffered `sustained_high_load` (`16,000` flows, `max_pending_batches=256`, `312.51 flows/s`) dropped `0` flows, and `shutdown_while_queued` (`8,000` flows) drained cleanly in `36,562 ms` with `0` loss.
- **Dashboard & Alert Integrity Fixes Implemented in M9 (`detection/pipeline.py`, `dashboard/models.py`, `dashboard/service.py`, `dashboard/pages/overview.py`, `dashboard/app.py`)**:
  - **Root cause fixed**: Previously `NetSentinelPipeline.get_queue_telemetry()` checked only cumulative `_batches_dropped_queue_full > 0`, making `degraded_monitoring` sticky forever even after queues drained cleanly.
  - **New state model**: Separated `active_overload` (clears automatically when `pending_batches < max_pending_batches` and post-overflow healthy batches process) from `recovered_since_overflow` (`pending == 0` and clean post-overflow processing) and added `acknowledge_degraded_state()`. Acknowledgment is **refused (`False`)** while saturation (`active_overload`) or `CaptureState.ERROR` persists, and **clears `degraded_monitoring` / `DEGRADED MONITORING` dashboard banners cleanly once recovered**, while keeping cumulative `batches_dropped_queue_full` / `flows_dropped_queue_full` intact for auditability.
  - **Collector-level overflow visibility**: Added `"COLLECTOR OVERFLOW"` warning propagation in `DashboardDataService.get_state()` whenever `collector_metrics["packets_dropped_queue_full"] > 0`.

### 5.2 Verified M9 Recovery, Concurrency & Resource Results (`m9_model_readiness_audit.json`)
- **Overflow-to-Recovery Lifecycle (`max_pending_batches = 2`)**:
  - During burst: `batches_submitted=16, dropped=13 (416 flows), active_overload=True, recovered_since_overflow=False, acknowledge_degraded_state() -> False`.
  - After drain + healthy follow-up batch: `pending=0, batches_processed=4, active_overload=False, recovered_since_overflow=True, can_acknowledge_degraded=True`, warning updated to `(RECOVERED, awaiting acknowledgment)`.
  - After `acknowledge_degraded_state()`: returned `True`, `degraded_monitoring=False`, `warnings=[]`, cumulative `batches_dropped_queue_full=13, flows_dropped_queue_full=416` preserved.
- **Concurrent 4-Producer Accounting (`4 x 10 = 40` batches, `640` flows, `max_pending_batches = 8`)**:
  - Exact thread conservation after `pipe.stop()`: `batches_submitted=40 == batches_processed (9) + batches_dropped_queue_full (31)`, `pending_batches=0`, `flows_submitted=640 == 144 + 496`.
- **Process Memory (`K32GetProcessMemoryInfo`)**: Baseline `262.95 MB` working set (`930.27 MB` private); post-audit working set `856.16 MB`, peak working set `1,420.82 MB`.

---

## 6. Phase 5 & Phase 6 — Model Selection & Release Readiness Audit

### 6.1 Model Selection Recommendation
- **Selection**: **Option C — Candidate-specific selection based on deployment profile** (see [MODEL_SELECTION_MATRIX.md](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/audit/m9_model_readiness/MODEL_SELECTION_MATRIX.md)):
  - **Recommended default for controlled HTTP/DoS-exposed staging**: `candidate_004_cse2018_l3_dos` (`v2/test op_F1 = 0.9679`, Slowloris unseen `59.02%` / PCAP `92.55%`, `0/21` missed OOD, `80x` fewer `.13` enterprise FPs).
  - **Recommended only for low-FP clean-host baseline pilots**: `candidate_003_cse2018_l3` (`0` FPs on `26a`, `3` FPs on `.29`, full RF+XGB calibration).
- **Default Not Mutated**: `ModelManager.discover_bundles()` remains unchanged (`preferred_order = ("candidate_003", "candidate_002", "candidate_001")`).
- **Operational Readiness Verdict**: **Controlled Local Staging / Passive Research Pilot Only**. Do **not** deploy to unattended production until `PORT_SCAN` is acquired and validated, `rf_binary` calibration on `c004` is fixed in a new `candidate_005`, and privileged live NIC testing completes.

### 6.2 Phase 6 Startup Modes & Passive-Only Checks (`m9_model_readiness_audit.json` & `test_m9_model_readiness.py`)
1. **Valid Trained Model (`c004` / `c003`)**: `ml_available=True`, `bundle_version=2.0.0-cse2018-l3-dos-004`, `passive_only=True`, `model_load_error=None` — **Verified**.
2. **No Model Available (`auto_discover_models=True` on clean checkout & empty dir)**: Clean fallback to `bundle_version="unavailable-baseline-only"`, `ml_available=False`, explicit warning surfaced — **Verified**.
3. **Incompatible Model Bundle (`schema_hash` mismatch)**: Direct `ModelManager.load_bundle()` raises `SchemaValidationError`; `NetSentinelPipeline` catches cleanly, sets `model_load_error`, falls back to baseline-only, and surfaces dashboard warning — **Verified**.
4. **No Network Capture Permissions (`PermissionError` on `collector.start`)**: Enters `capture_state="error"`, preserves `mode="LIVE"` (zero silent `DEMO` fallback), populates `capture_error` and `Live capture error` / `DEGRADED MONITORING` warnings — **Verified**.
5. **Passive-Only & MAC-Identity Separation**: Verified `agent/network_collector.py` uses strictly passive capture (`passive_only=True` in snapshots/alerts) and MAC-derived flows populate `mac_derived_devices` cleanly without inflating `verified_devices` — **Verified**.

---

## 7. Phase 7 — Executed Tests & Verification Commands

| Check | Exact Command | Result | Notes |
|---|---|---|---|
| **New M9 Tests** | `.\.venv\Scripts\pytest.exe tests/test_m9_model_readiness.py -q` | Exit `0`: **`6 passed in 10.38s`** | Synthetic fixtures + real concurrency/recovery/4-mode checks |
| **Full Repository Test Suite** | `.\.venv\Scripts\pytest.exe -q` | Exit `0`: **`156 passed, 1 warning in 153.86s`** | Ran after final code edit; 1 IsolationForest small-fixture `UserWarning` |
| **Dependency Integrity** | `.\.venv\Scripts\python.exe -m pip check` | Exit `0`: **`No broken requirements found.`** | Verified clean venv dependencies |
| **Package & App Imports** | `.\.venv\Scripts\python.exe -c "import agent, data_pipeline, detection, dashboard, training; from dashboard.app import main; from detection.pipeline import NetSentinelPipeline; print('IMPORTS_OK')"` | Exit `0`: **`IMPORTS_OK`** | Standalone import verification |
| **Real Model & PCAP Benchmark** | `.\.venv\Scripts\python.exe "...\scratch\run_m9_readiness_audit.py"` | Exit `0` (`20m51s`): wrote `m9_model_readiness_audit.json` | Evaluated genuine `c003` & `c004` across `v2/test.npz` + 5 CSE-CIC-IDS2018 PCAPs |
