# NetSentinel AI 2.0 — M8: Evaluation Integrity, DoS Recall and Pipeline Reliability Completion Report

**Repository:** `Walterwhite10151/NetSentinelAI`  
**Milestone Branch:** `feature/martin-reliability-hardening`  
**Baseline Branch / SHA (M7):** `feature/martin-detection-validation` (`e02e16cb9b60345403bbf1e86b61903cd99ebe33`)  
**M8 Implementation Commit SHA:** `b49a9b574ba2fddf0637c111f06a5108a76cb3c6`  
**Untouched `main` SHA:** `7095b0f71714832cfb02b795c801f24abb4d3158`  

---

## 1. Root Causes Investigated & Resolved

### 1.1 Missing 4,400 Flows in M7 BOTNET Confusion Matrix (`35,498 != 39,898`) — RESOLVED
- **Root Cause:** In M7 (`botnet_host_29`, `39,898` total flows = `29,801` `BOTNET` + `10,097` `NORMAL`), `tp=29,766`, `fp=3`, `fn=35`, `tn=5,694` summed to `35,498`. The exact `4,400` difference (`39,898 - 35,498 = 4,400`) consisted of **`NORMAL` flows routed to non-`NORMAL`/non-`MALICIOUS` verdicts**: `186 UNCERTAIN_REVIEW + 925 UNKNOWN_OOD + 3,289 UNUSUAL_BEHAVIOUR = 4,400`. When `verdict` was `UNCERTAIN_REVIEW`/`UNKNOWN_OOD`/`UNUSUAL_BEHAVIOUR` on positive (`BOTNET`) flows (`2` flows), they were added to `fn` (`33 NORMAL + 2 UNKNOWN_OOD = 35`), whereas those `4,400` abstained/drift verdicts on `NORMAL` (`negative_non_normal_abstain`) were excluded from `tn` without appearing as an explicit cell in the confusion matrix summary.
- **Resolution:** Implemented `detection/evaluation.py` (`OperationalEvaluationReport` & `evaluate_operational_flows()`) enforcing an exact runtime flow-conservation invariant over ALL `N` flows, separating:
  1. **Direct packet-level ML detections** (`tp_direct_ml`) vs. **session-context-inherited correlations** (`tp_session_inherited`) via explicit `DecisionBreakdown.detection_origin`.
  2. **Metric Suite A (Conventional binary on resolved `MALICIOUS`/`NORMAL` predictions)**, explicitly reporting `conventional_excluded_abstain_count`.
  3. **Metric Suite B (End-to-end operational metrics across all `N` flows)**, counting uncertain/OOD/unusual/excluded verdicts on positives as misses (`operational_fn_total`) and reporting `negative_non_normal_abstain` + `negative_non_normal_rate` cleanly.

### 1.2 DoS Recall Misses (GoldenEye vs. Slowloris, `63.81%` in M7) — PARTIALLY RESOLVED
- **Root Cause Breakdown (`Thursday-15-02-2018_UCAP172.31.69.25.pcap`, `57,201` flows):**
  1. **Zero Slowloris Training Coverage in `candidate_003`:** Inspection of `D:\NetSentinelDatasets\prepared\cse2018_l3_v1\` (`train=14,461`, `val=3,099`, `test=3,099` `DOS_DDOS`) proved **100% of `DOS_DDOS` training/val/test rows came from `DoS attacks-GoldenEye`** (`18.219.211.138`, `13:27:42Z..14:11:45Z`) and **`0` rows from `DoS attacks-Slowloris`** (`18.217.165.70`, `15:00:12Z..15:42:01Z`), which began after M6's packet budget cutoff.
  2. **Slowloris (`14,580` PCAP flows) on `candidate_003`:** Only `1,972` detected (`13.53%`); `6,466 UNCERTAIN_REVIEW` (`5,945` `(1,1,0,0,0)` midstream slow keep-alives), `2,908 UNKNOWN_OOD` (`2,750` multi-packet keep-alives hitting `OOD_SUPERVISED_DISAGREEMENT`), `3,192 NORMAL` (`2,231` `(3,0,syn=3,rst=0)` slow-open probes).
  3. **GoldenEye (`40,558` PCAP flows) on `candidate_003`:** `33,212` detected (`81.89%`; `27,770 / 27,772 = 99.99%` of direct flows + `5,442` valid session tails), while `7,344` were `1-packet` late `RST` tails (`expired_context_uncertain`) arriving `> 10.0s` after connection timeout and conservatively marked `UNCERTAIN_REVIEW`.
- **Remediative Retraining (`candidate_004_cse2018_l3_dos`, preserving `candidate_003`):**
  - Prepared `D:\NetSentinelDatasets\prepared\cse2018_l3_v2` using all `57,201` flows of `Thursday-15-02` stratified chronologically with embargo **per sub-attack window** (`GoldenEye` and `Slowloris` each 70/15/15 without cross-family temporal leakage, `Friday-02-03-2018_172.31.69.29.pcap` still 100% held out). Prepared sizes: `train=53,129` (`DOS_DDOS=24,827`, `NORMAL=14,218`, `BOTNET=13,889`, `BRUTE_FORCE=56`, `WEB_ATTACK=139`, `PORT_SCAN=0`), `val=11,385`, `test=11,383`, `unknown_ood=21` (`Infilteration`).
  - Trained and exported `candidate_004_cse2018_l3_dos` (`2.0.0-cse2018-l3-dos-004`, validation-optimized `attack_threshold=0.22`, `multiclass_attack_threshold=0.26`).

### 1.3 Pipeline Bounded-Queue Overflow Behavior — RESOLVED
- **Root Cause:** `NetSentinelPipeline.submit_flows()` previously dropped overflowing batches on `queue.Full` silently (no log warning, no `batches_submitted`/`flows_submitted`/`flows_dropped_queue_full`/`queue_high_water_mark`, no `degraded_monitoring` flag), risking missed alerts, split parent/child session correlation, and misleadingly clean dashboard KPIs.
- **Resolution:** Updated `NetSentinelPipeline`, `DashboardDataService`, `OverviewMetrics`, and `dashboard/pages/overview.py` to track `batches_submitted`, `batches_processed`, `batches_dropped_queue_full`, `flows_submitted`, `flows_processed`, `flows_dropped_queue_full`, `pending_batches`, `max_pending_batches`, `queue_high_water_mark`, `processing_errors`, and `degraded_monitoring` + `degraded_reasons`, emit explicit overflow warnings (`logger.warning`), surface `DEGRADED MONITORING` banners in `DashboardState.warnings` and UI cards, and preserve non-blocking bounded queuing + full drain on `stop()`.

---

## 2. Session-Context Safety Audit (`detection/session_context.py`, `detection/detection_engine.py`)

- **Status:** **RESOLVED**
- Audited and hardened:
  - Strict order-independent bidirectional 5-tuple matching (`TCP, min((ip, port)), max((ip, port))`) — zero IP-only matching.
  - Strict lookup TTL enforcement (`context_ttl_seconds=10.0s`, even when `aggregator_idle_grace_seconds=300.0` retains closed sessions across delayed offline PCAP flushes).
  - Active/non-FIN flows (`SYN` reuse or incomplete sessions) immediately call `invalidate()`, blocking stale evidence across reused ports.
  - Original flow directionality (`src_ip/dst_ip/src_port/dst_port`) and raw `model_outputs` remain untouched.
  - Added explicit `DecisionBreakdown.detection_origin` (`direct_ml`, `session_context_inherited`, `uncertain_missing_context`, `baseline_only`) and propagated it into `StructuredThreatAlert.supervised_evidence["detection_origin"]` so session correlation never fabricates independent packet-level ML detections.
  - Teardown continuations and midstream orphans force `allow_baseline_update=False`, preventing baseline poisoning.

---

## 3. Before / After Complete Accounting & Confusion Matrices

### 3.1 Untouched `cse2018_l3_v2\test.npz` Split (`n = 11,383`, Direct ML Only — Zero Session Context)

| Subset (`Support`) | Model | TP | FP | FN (Norm) | Abstain+ (`Unc`/`OOD`/`Unu`) | TN | Abstain- (`Unc`/`OOD`/`Unu`) | Conv P / R / F1 (`Evaluated`) | Op P / R / F1 / FPR (`Full N`) |
| --- | --- | ---: | ---: | ---: | --- | ---: | --- | --- | --- |
| Overall (`Pos=8,338, Neg=3,045`) | `c003` | 7,396 | 17 | 602 | `132 / 176 / 32` | 1,849 | `55 / 250 / 874` | `0.9977 / 0.9247 / 0.9598` (`9,864`) | `0.9977 / 0.8870 / 0.9391 / 0.0056` |
| Overall (`Pos=8,338, Neg=3,045`) | **`c004`** | **7,830** | **11** | **262** | `241 / 5 / 0` | **2,676** | `103 / 243 / 12` | **`0.9986 / 0.9676 / 0.9829`** (`10,779`) | **`0.9986 / 0.9391 / 0.9679 / 0.0036`** |
| `DoS attacks-GoldenEye` (`4,134`) | `c003` | 4,132 | 0 | 0 | `0 / 2 / 0` | — | — | `1.0000 / 1.0000 / 1.0000` (`4,132`) | `1.0000 / 0.9995 / 0.9998 / —` |
| `DoS attacks-GoldenEye` (`4,134`) | **`c004`** | **4,134** | 0 | 0 | `0 / 0 / 0` | — | — | **`1.0000 / 1.0000 / 1.0000`** (`4,134`) | **`1.0000 / 1.0000 / 1.0000 / —`** |
| `DoS attacks-Slowloris` (`1,186`) | `c003` | 265 | 0 | 596 | `119 / 174 / 32` | — | — | `1.0000 / 0.3078 / 0.4707` (`861`) | `1.0000 / 0.2234 / 0.3653 / —` |
| `DoS attacks-Slowloris` (`1,186`) | **`c004`** | **700** | 0 | **256** | `230 / 0 / 0` | — | — | **`1.0000 / 0.7322 / 0.8454`** (`956`) | **`1.0000 / 0.5902 / 0.7423 / —`** |
| `Bot` (`2,976`) | `c003` / `c004` | 2,970 / 2,965 | 0 / 0 | 6 / 6 | `0/0/0` / `0/5/0` | — | — | `1.0 / 0.9980` / `1.0 / 0.9980` | `0.9980 F1` / `0.9981 F1` |
| `Brute Force -Web` (`30`) | `c003` / `c004` | 17 / 19 | 0 / 0 | 0 / 0 | `13/0/0` / `11/0/0` | — | — | `1.0 / 1.0` / `1.0 / 1.0` | `0.5667 R` / **`0.6333 R`** |
| `FTP-BruteForce` (`12`) | `c003` / `c004` | 12 / 12 | 0 / 0 | 0 / 0 | `0/0/0` | — | — | `1.0 / 1.0 / 1.0` | `1.0 / 1.0 / 1.0` |

### 3.2 Unseen Held-Out BOTNET Host (`Friday-02-03-2018_172.31.69.29.pcap`, `N = 39,898`: `29,801` `BOTNET`, `10,097` `NORMAL`)

Every single row accounts cleanly (`TP + FP + OpFN + TN_resolved + NegAbstain == 39,898` with `0` excluded):

| Run Config | `tp_direct_ml` | `tp_session_inherited` | `tp_total` | `fp` | `fn_norm` + `ood_pos` | `tn_direct` + `tn_inh` | `neg_non_norm_abstain` (`Unc/OOD/Unu`) | Conv P / R / F1 (`Conv Eval`) | Operational Recall / F1 / FPR | Strict Direct ML Recall |
| --- | ---: | ---: | ---: | ---: | --- | ---: | --- | --- | --- | --- |
| `c003` Direct ML (`ctx=False`) | 14,883 | 0 | 14,883 | 2 | `14,917 + 1` | `4,891 + 0` | `5,204` (`485 / 496 / 4,223`) | `0.9999 / 0.4994 / 0.6661` (`34,693`) | `0.4994 / 0.6661 / 0.000198` | `0.499413` |
| `c003` With Context (`ctx=True`) | 14,883 | 14,883 | 29,766 | 3 | `33 + 2` | `5,298 + 396` | `4,400` (`186 / 925 / 3,289`) | `0.9999 / 0.9989 / 0.9994` (`35,496`) | `0.9988 / 0.9994 / 0.000297` | `0.499413` |
| `c004` Direct ML (`ctx=False`) | 14,880 | 0 | 14,880 | 17 | `33 + 4 (+14,884 unc)` | `7,139 + 0` | `2,941` (`827 / 488 / 1,626`) | `0.9989 / 0.9978 / 0.9983` (`22,069`) | `0.4993 / 0.6658 / 0.001684` | `0.499312` |
| `c004` With Context (`ctx=True`) | 14,880 | 14,880 | 29,760 | 26 | `33 + 8` | `6,537 + 371` | `3,163` (`440 / 921 / 1,802`) | `0.9991 / 0.9989 / 0.9990` (`36,727`) | `0.9986 / 0.9989 / 0.002575` | `0.499312` |

*(Conservation check: for `c003 ctx=True`: `29,766 + 3 + (33+2) + 5,694 + 4,400 = 39,898`; for `c004 ctx=True`: `29,760 + 26 + (33+8) + 6,908 + 3,163 = 39,898`. Session inheritance accounts for `50.0%` (`14,880/14,883`) of `tp_total`, strictly distinguished from `tp_direct_ml`.)*

### 3.3 Independent PCAP Scenario Evaluations (`candidate_004`, `ctx=True`)

| Scenario (`N`) | `tp_dir` + `tp_inh` (`tp_tot`) | `fp` | `op_fn` (`Norm/Unc`) | `tn_res` | `neg_non_norm` (`Unc/OOD/Unu`) | Operational R / F1 / FPR | Strict Direct ML Recall |
| --- | --- | ---: | --- | ---: | --- | --- | --- |
| `normal_preattack_26a` (`3,032`) | `0 + 0` (`0`) | 6 | `0 / 0` | `2,302` (`2,114+188`) | `724` (`126 / 385 / 213`) | `— / — / 0.001979` | `—` |
| `web_attack_28` (`3,556`, `Pos=414`) | `197 + 194` (`391`) | 10 | `0 / 23` | `1,654` (`1,308+346`) | `1,478` (`137 / 1,194 / 147`) | `0.9444 / 0.9595 / 0.003183` | `0.475845` |
| `infiltration_ood_13` (`50,518`, `21 OOD`, `50,497 Norm`) | `0 + 0` (`0`) | 1 | `0 / 0` | `5,070` (`5,053+17`) | `45,426` (`196 / 324 / 44,906`) | `— / — / 0.000020` (`OOD: 9 OOD + 12 Unc, 0 MAL`) | `—` |
| `dos_goldeneye_slowloris_25_full` (`57,201`, `Pos=55,138`) | `41,078 + 5,630` (`46,708`) | 7 | `771 / 7,659` | `1,780` (`1,398+382`) | `276` (`125 / 30 / 121`) | `0.8471 / 0.9172 / 0.003393` (`vs M7 0.6381 R / 0.0155 FPR`) | `0.745003` |

*(Note: `dos_goldeneye_slowloris_25_full` PCAP overlaps in-time flows included in `v2` splits; unbiased untouched Slowloris vs GoldenEye generalization is measured strictly on `v2\test.npz` in Section 3.1 above.)*

---

## 4. Queue Reliability, Load Profiles & Performance (`m8_full_validation_and_load.json`)

Measured with `candidate_004` on real CSE-CIC-IDS2018 PCAP flows + OS `K32GetProcessMemoryInfo` / `time.process_time()`:

- **Synchronous Throughput & Latency (`botnet_29 c004 ctx=True`, `39,898` flows):** `79.145s`, **`504.11 flows/sec`**, `p50=1.8931 ms`, `p95=2.3423 ms`, `p99=3.7389 ms`. (`dos_25 c004`: `486.24 flows/s`, `p50=1.977 ms`, `p99=4.9702 ms`; `web_28`: `491.62 flows/s`).

| Async Load Profile (`queue_and_load_validation`) | Input Flows (Batch / MaxPending) | Submitted (`Batches/Flows`) | Processed (`Batches/Flows`) | Dropped (`Batches/Flows`) | Queue HWM | `degraded_monitoring` | Wall / CPU / Eff. Rate | Stop Drain Time / Worker Alive | OS Memory After (`WS / PeakWS / Private MB`) |
| --- | --- | ---: | ---: | ---: | ---: | :---: | --- | --- | --- |
| `normal_load` | `3,032` (`64 / 64`) | `48 / 3,032` | `48 / 3,032` | `0 / 0` | `44` | `False` | `14.273s / 13.328s (93.4%) / 212.43/s` | `107.54 ms / False` | `778.11 / 941.31 / 1,509.09` |
| `sustained_high_load` | `16,000` (`128 / 256`) | `125 / 16,000` | `125 / 16,000` | `0 / 0` | `125` | `False` | `51.198s / 45.750s (89.4%) / 312.51/s` | `103.87 ms / False` | `776.37 / 941.31 / 1,506.61` |
| `burst_overflow_load` | `12,000` (`64 / 16`) | `188 / 12,000` | `17 / 1,088` | **`171 / 10,912`** | `16` | **`True`** | `4.918s / 4.547s (92.5%) / 221.25/s` | `110.40 ms / False` | `776.42 / 941.31 / 1,506.61` |
| `shutdown_while_queued` | `8,000` (`64 / 128`) | `125 / 8,000` | `125 / 8,000` | `0 / 0` | `125` | `False` | `36.564s / 33.547s (91.8%) / 218.79/s` | `36,562.09 ms / False` | `768.86 / 941.31 / 1,503.61` |

---

## 5. Exported Model Candidate `candidate_004_cse2018_l3_dos` Manifest & Checksums

- **Bundle Directory:** `D:\NetSentinelDatasets\models\v2\candidate_004_cse2018_l3_dos` (with `candidate_003_cse2018_l3` preserved untouched).
- `rf_binary.joblib`: `75e6b649c86d110cbd74646bfb8006c2586f0584566d52a07092662712a00eb4`
- `xgb_binary.joblib`: `c1cede4df04c4f3d264ef540c2e4226ceb6e4e0e62b0fbc5676b8832f6564db8`
- `rf_multiclass.joblib`: `d35e14bceea1fc7d0145c207d881bff6a842bf9b70a42a9d5adc4890c9048179`
- `xgb_multiclass.joblib`: `da10127c25c645b085585e797f0dadfeea3cd577189208d9bcf3bb3ba25f8f2d`
- `isolation_forest.joblib`: `6f81a56c43b3987d3fe7c7617c71e66e653afd8057d872eb4eafe1c875944ca3`
- `ood_stats.json`: `cea29a2bd65d142c36c6b041a64976215da7d8d2dc62e53c7b34bf0588aa3751`

---

## 6. Full Test Results (Run After Final Code & Test Edit)

- `.\.venv\Scripts\pytest.exe tests/test_m8_reliability_and_accounting.py -q` → **3 passed in 8.72s**
- `.\.venv\Scripts\pytest.exe -q` → **150 passed, 1 warning** (`IsolationForest max_samples` in synthetic M4 test) in **181.20s** (unit & synthetic/PCAP fixture tests; real CSE-CIC-IDS2018 evaluations reported separately in Sections 3 & 4)
- `.\.venv\Scripts\python.exe -m pip check` → **No broken requirements found** (exit `0`)

---

## 7. Remaining Limitations

1. **`PORT_SCAN` Support Remains Zero (`NOT VERIFIED`):** Official CIC-IDS2017 server timed out and CSE-CIC-IDS2018 lacks a `PortScan` label.
2. **Slowloris Single/Probe Flows (`59.02%` Untouched Test Operational Recall, `PARTIALLY RESOLVED`):** Adding Slowloris training examples lifted Slowloris untouched operational recall from `22.34%` to `59.02%` (`conventional_recall=73.22%`, `F1=0.8454`, `OOD=0`), while `256` brief/probe Slowloris flows remain indistinguishable from benign partial opens at flow level and `230` abstain as `UNCERTAIN_REVIEW`.
3. **Candidate `004` vs `003` Threshold Calibration Tradeoff on Clean Normal (`PARTIALLY RESOLVED`):** Candidate `004`'s validation-selected threshold (`0.22` vs `0.30`) improved `v2` test `overall` FPR (`0.0056 -> 0.0036`) and cut normal abstentions (`38.7% -> 11.8%`), while on held-out `.29.pcap` (`10,097` normal flows) resolved FPR moved from `0.000297` (`3 FP`) to `0.002575` (`26 FP`).
4. **Live-NIC Wire Replay (`NOT VERIFIED`):** Async queue overflow, backpressure telemetry, and graceful shutdown were validated on replayed real PCAP flows and mocked adapters rather than live attack injection on a physical NIC.
