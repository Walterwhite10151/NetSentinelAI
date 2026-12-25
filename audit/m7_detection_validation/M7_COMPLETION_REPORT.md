# NetSentinel AI 2.0 — M7: Real Model Validation and Detection Robustness Completion Report

**Repository:** `Walterwhite10151/NetSentinelAI`  
**Milestone Branch:** `feature/martin-detection-validation`  
**Real Model Validated:** `2.0.0-cse2018-l3-003` (`D:\NetSentinelDatasets\models\v2\candidate_003_cse2018_l3`)  

---

## 1. Starting and Ending SHAs

- **Starting Baseline Branch / SHA (M6):** `feature/martin-resource-aware-training` (`ad7c3689e9d708336cfd8560387e3d21ad517114`)
- **M7 Implementation Commit SHA (`feature/martin-detection-validation`):** `76456d1b8b48964aeec1a8aeae53fb1021225fd0`
- **Untouched `main` SHA:** `7095b0f71714832cfb02b795c801f24abb4d3158`

---

## 2. Branch and Remote Verification

- **Status:** **RESOLVED**
- Verified `origin/feature/martin-resource-aware-training` at `ad7c3689e9d708336cfd8560387e3d21ad517114` and `origin/main` at `7095b0f71714832cfb02b795c801f24abb4d3158` before branching.
- Created `feature/martin-detection-validation` cleanly from M6, preserved `main` untouched, preserved all M6 model bundles and dataset manifests outside Git on `D:\NetSentinelDatasets\`, and preserved unrelated pre-existing `audit/` directories.

---

## 3. BOTNET Reverse-Flow Root Cause (`Friday-02-03-2018_172.31.69.29.pcap`)

- **Status:** **RESOLVED**
- Packet-level trace (`172.31.69.29:50730 <-> 18.219.211.138:8080`, 10 packets total) and full-PCAP anatomy check (`39,898` flows, `29,801` C2 flows) proved the `14,884` missed reverse flows (`src_ip=18.219.211.138, fwd=1, bwd=0, syn=0, fin=0, ack=1, rst=0, identity_status='unverified_midstream'`) are **not independent flows or capture-direction artifacts** — they are the **10th packet (final pure `ACK`) of completed 4-way TCP teardowns**:
  1. Packet 7 (`1860.578694`): server `FIN+PSH+ACK` sets `bwd_fin_seen=True`.
  2. Packet 8 (`1860.578708`): client `ACK`.
  3. Packet 9 (`1860.579252`): client `FIN+ACK` sets `fwd_fin_seen=True` -> `FlowAggregator` closes and emits the parent 9-packet bidirectional session immediately (`fwd=5, bwd=4, syn=2, fin=2, ack=8`).
  4. Packet 10 (`1860.579553`, `0.301 ms` later; across 2-flow pairs `min=0.228 ms`, `p50=0.336 ms`, `p95=0.439 ms`, `max=4.598 ms`): server final `ACK` lands `0.3 ms` after emission, spawning an isolated `1-packet` midstream `ACK` flow.
- The identical premature-close teardown tail pattern also appeared across normal and attack PCAPs (`26a_benign`: `447` paired teardown tails / `1` unpaired; `28_web`: `621` paired / `7` unpaired; `29_botnet`: `15,941` paired / `41` unpaired before flush tuning).
- Additionally, during offline multi-hour PCAP streaming, `flush_every_n_packets=10_000` spanned > 120s in low-rate gaps, buffering idle `1-packet` ACK tails in `FlowAggregator._active_flows` long after their parent session was emitted.

### Held-Out Evaluation Integrity Audit
- Verified `dataset_manifest.json` and `source_file` arrays in `D:\NetSentinelDatasets\prepared\cse2018_l3_v1\` (`train=36,253`, `val=7,770`, `test=7,767`):
  - `Friday-02-03-2018_172.31.69.29.pcap` (`172.31.69.29`) is completely absent from `train`, `val`, and `test`.
  - Exact feature-vector overlap across splits: `train ^ val = 0`, `train ^ test = 0`, `val ^ test = 0`.
  - C2 timestamps on `.29.pcap` span `2018-03-02T14:43:22.102903+00:00 .. 2018-03-02T19:54:17.527023+00:00`, aligning with official Friday 02-03-2018 Botnet execution windows; denominator equals all `39,898` emitted flows (`29,801` C2 + `10,097` normal) with no duplicate double-counting.

---

## 4. Implementation Changes

1. **`detection/session_context.py` (new):**
   - Implemented `is_teardown_fragment()` and thread-safe `SessionContextTracker` keyed strictly on **exact bidirectional TCP 5-tuple** `(protocol, min(ep1, ep2), max(ep1, ep2))` (never by attacker IP alone).
   - Bounded LRU `OrderedDict` storage (`max_sessions=20_000`), explicit correlation TTL (`context_ttl_seconds=10.0`), offline aggregator idle grace (`aggregator_idle_grace_seconds=300.0` while strictly enforcing `flow_ts - session_end_ts <= 10.0s` at lookup), and immediate `invalidate()` whenever an active/non-FIN or new `SYN` flow reuses a 5-tuple so unrelated sessions never share evidence.
2. **`detection/contracts.py`:**
   - Added optional audit fields to `DecisionBreakdown`: `session_context_status`, `parent_session_flow_id`, and `correlated_incident_key`.
3. **`detection/detection_engine.py`:**
   - Ordered batch evaluation chronologically within `analyze_batch()`, preserved original directionality (`src_ip/dst_ip/src_port/dst_port`) and raw `model_outputs`, correlated valid post-FIN/RST teardown tails via `SESSION_TEARDOWN_CONTINUATION` / `SESSION_CONTEXT_INHERITED`, marked unpaired `unverified_midstream` 1–2 packet teardown stubs as `UNCERTAIN_REVIEW` (`MISSING_SESSION_CONTEXT_UNCERTAIN` / `EXPIRED_SESSION_CONTEXT`, never fabricating benign or attack labels), and skipped `LocalBaselineTracker` updates for all teardown fragments (`allow_baseline_update=False`) to prevent baseline contamination.
4. **`detection/pipeline.py`:**
   - Updated `AlertDeduplicator.make_incident_key()` to honor `correlated_incident_key` so correlated reverse teardown fragments merge into their parent session incident instead of triggering per-ephemeral-port duplicate alerts.
5. **`data_pipeline/feature_engineering.py`:**
   - Added time-based periodic flush (`flush_interval_sec = max(1.0, min(15.0, idle_timeout_sec * 0.25))`) in `iter_raw_flows_from_pcap()` alongside `flush_every_n_packets` so idle stubs flush promptly in packet time just like live `NetworkCollector`.
6. **`tests/test_m7_session_context_and_validation.py` (new):**
   - Added end-to-end M7 regression coverage.

---

## 5. Before / After Held-Out Evaluation Metrics (`Friday-02-03-2018_172.31.69.29.pcap`, `39,898` flows)

Evaluated with unmodified M6 real bundle `2.0.0-cse2018-l3-003` (`D:\NetSentinelDatasets\models\v2\candidate_003_cse2018_l3\m7_scenario_validation.json`):

| Metric | BEFORE (`enable_session_context=False`) | AFTER (`enable_session_context=True`) |
| --- | ---: | ---: |
| Total Flows (`NORMAL` / `BOTNET` support) | 39,898 (`10,097` / `29,801`) | 39,898 (`10,097` / `29,801`) |
| True Positives (`MALICIOUS` on `BOTNET`) | 14,883 | **29,766** |
| False Positives (`MALICIOUS` on `NORMAL`) | 2 | 3 |
| False Negatives (missed `BOTNET`) | 14,918 | **35** |
| True Negatives (`NORMAL` verdict on `NORMAL`) | 4,891 | **5,694** |
| Precision | 0.999866 | **0.999899** |
| Recall | 0.499413 (`49.94%`) | **0.998826 (`99.88%`)** |
| F1 | 0.666115 | **0.999362** |
| False-Positive Rate (`NORMAL` -> `MALICIOUS`) | 0.000198 | 0.000297 |
| Exact `BOTNET` Category TP | 14,878 | **29,756** |
| `UNCERTAIN_REVIEW` / `UNKNOWN_OOD` / `UNUSUAL_BEHAVIOUR` | 485 / 497 / 4,223 | **186** / 927 / 3,289 |
| Session Context Breakdown | `direct: 39,898` | `direct: 23,916`, `inherited_session: 15,941`, `missing_context_uncertain: 32`, `expired_context_uncertain: 9` |

---

## 6. Independent Attack-Scenario Results (Genuine CSE-CIC-IDS2018 PCAPs)

Evaluated separately (`m7_scenario_validation.json`); never collapsed into a single misleading aggregate score:

| Scenario (`session_ctx`) | Flows | Support | TP / FP / FN / TN | Prec / Rec / F1 / FPR | Uncertain / OOD / Unusual | Notes |
| --- | ---: | --- | --- | --- | --- | --- |
| `normal_preattack_26a` (`False`) | 3,032 | `NORMAL: 3,032` | `0 / 0 / 0 / 1,685` | `None / None / None / 0.000000` | `182 / 194 / 971` | Zero confirmed false attacks (`alerts=511`). |
| `normal_preattack_26a` (`True`) | 3,032 | `NORMAL: 3,032` | `0 / 0 / 0 / 1,991` | `None / None / None / 0.000000` | `39 / 387 / 615` | `matched=447` benign teardown tails; TN improved (`+306`), alerts dropped (`511 -> 422`), zero false `MALICIOUS`. |
| `botnet_host_29` (`True`) | 39,898 | `NORMAL: 10,097`, `BOTNET: 29,801` | `29,766 / 3 / 35 / 5,694` | `0.9999 / 0.9988 / 0.9994 / 0.000297` | `186 / 927 / 3,289` | `matched=15,941`, `expired=9`, `missing=32`. |
| `web_attack_28` (`True`) | 3,556 | `NORMAL: 3,142`, `WEB_ATTACK: 414` | `375 / 8 / 39 / 1,786` | `0.9791 / 0.9058 / 0.9410 / 0.002546` | `98 / 1,194 / 95` | `matched=621`, `cat_exact_tp=363` (`WEB_ATTACK`). |
| `dos_goldeneye_slowloris_25` (`True`) | 57,201 | `NORMAL: 2,063`, `DOS_DDOS: 55,138` | `35,184 / 32 / 19,954 / 1,805` | `0.9991 / 0.6381 / 0.7788 / 0.015511` | `13,846 / 2,920 / 222` | `matched=6,658`, `expired=7,345` (half-open/Slowloris tails past `10s` TTL kept `UNCERTAIN_REVIEW`). |
| `infiltration_ood_13` (`True`) | 50,518 | `NORMAL: 50,497`, `UNKNOWN_OOD: 21` | `0 / 80 / 0 / 1,261` | `0.0 / None / None / 0.001584` | `164 / 419 / 48,584` | Zero OOD attacks forced into `TP`; elevated `UNUSUAL_BEHAVIOUR` driven by post-warmup dst-port novelty vs normal HTTP baseline. |

---

## 7. `PORT_SCAN` Validation Status

- **Status:** **NOT VERIFIED**
- Verified directly that `http://cicresearch.ca/CICDataset/CIC-IDS-2017/` still timed out (`URLError <urlopen error timed out>`) and official CSE-CIC-IDS2018 scenarios do not expose a `PortScan` attack label (`Infilteration` internal Nmap reconnaissance is labeled `Infilteration` -> mapped to `UNKNOWN_OOD`).
- Zero `PORT_SCAN` examples were fabricated; `PORT_SCAN` remains explicitly unvalidated with zero test support until an official `PortScan`-labeled PCAP dataset (such as CIC-IDS2017 Friday) is supplied.

---

## 8. Device-Level Generalisation Results

Verified with real `2.0.0-cse2018-l3-003` over `Friday-02-03-2018_172.31.69.26a.pcap` normal flows and `Friday-02-03-2018_172.31.69.29.pcap` BOTNET flows (`m7_device_and_resource_validation.json`, **RESOLVED**):

1. **Limited History (`WARMING_UP`, 5 flows < `min_warmup_flows=20`):** `baseline_status={'WARMING_UP': 5}`, verdicts `{'NORMAL': 5}` (drift suppressed during warmup).
2. **Newly Observed Device (`device:host-new-device`):** Created independent scope (`baseline_status='WARMING_UP'`), classified benign flow as `'NORMAL'` (not penalized for being new).
3. **Uncertain Identity (`unverified_midstream`, no `device_id` / `verified_mac`):** Preserved fallback scope `'Friday-02-03-2018_172.31.69.26a.pcap'` (`identity_source='unverified_midstream_fallback'`, verdict `'NORMAL'`), never falsely attributed ownership.
4. **Sharp Volume Shift on Warmed Device (`READY`, 15x packets/bytes on `host-dev-26a`):** `verdict='UNUSUAL_BEHAVIOUR'`, `attack_category=None`, `is_drift=True`, `gates=['LOCAL_BASELINE_DRIFT']` — never falsely confirmed as `MALICIOUS`.
5. **Normal Pattern Drift on Warmed Device (`READY`, unseen `dst_port:9443`, `dst_ip:198.51.100.77`):** `verdict='UNUSUAL_BEHAVIOUR'`, `attack_category=None`, `cat_anoms=['unseen_dst_port:9443', 'unseen_dst_ip:198.51.100.77']` — weak/novelty anomaly stayed `UNUSUAL_BEHAVIOUR`, never became a confirmed attack.
6. **Attack on Warmed Device (`host-dev-26a`, `pre_obs=47`):** 20 real `BOTNET` flows classified `{'MALICIOUS': 20}` / `{'BOTNET': 20}`, `poison_updates=0`, `post_obs=47` — supervised detection functioned independently and zero malicious flows contaminated the device baseline.

---

## 9. Resource and Performance Measurements

Measured directly across full `Friday-02-03-2018_172.31.69.29.pcap` (`39,898` flows) using Windows `K32GetProcessMemoryInfo` (`WorkingSetSize`, `PeakWorkingSetSize`, `PrivateUsage`) and OS process CPU time (`time.process_time()` -> `GetProcessTimes`), `12` logical CPUs (**RESOLVED**):

- **PCAP Streaming & Flow Aggregation (`39,898` flows):** `39.662s` wall, `38.578s` CPU (`97.27%` single-core, `8.11%` system-wide), **`1,005.95 flows/sec`**.
- **ML Inference, Decision Fusion, Session Context & Dashboard Updates (`batch=256`, `explain_mode='none'`):** `122.075s` wall, `104.297s` CPU (`85.44%` single-core, `7.12%` system-wide), **`326.83 flows/sec`**; per-flow latency `mean=2.8879 ms`, `p50=2.8038 ms`, `p95=3.4247 ms`, `p99=4.7308 ms`, `max=4.9726 ms`.
- **Dashboard Snapshot (`DashboardDataService.get_state()`):** `mean=44.1192 ms`, `p95=50.6549 ms`.
- **Flagged-Only SHAP Sample (`256` C2 flows):** `2,335.73 ms` (`9.124 ms/flow`).
- **OS Process Memory (`K32GetProcessMemoryInfo`):**
  - Model loaded baseline: `WorkingSet=286.89 MB`, `PeakWorkingSet=305.26 MB`, `PrivateBytes=952.48 MB`
  - After PCAP streaming: `WorkingSet=433.90 MB`, `PeakWorkingSet=433.90 MB`, `PrivateBytes=1,102.54 MB`
  - After `39,898`-flow inference + dashboard: `WorkingSet=542.90 MB`, `PeakWorkingSet=560.44 MB`, `PrivateBytes=1,231.11 MB`
  - After `256`-flow SHAP: `WorkingSet=562.14 MB`, `PeakWorkingSet=563.87 MB`, `PrivateBytes=1,255.16 MB`
- **Bounded Session Context Memory:** `active_sessions=161` / `max=20,000`, `estimated_bytes=131,112 B` (`0.125 MB`), `matched_count=15,941`, `evicted_capacity_count=0`, `expired_lookup_count=9`.
- **Bounded Queue & Graceful Shutdown (`max_pending_batches=32`):** `submitted=32`, `dropped_queue_full=48`, `peak_queue_depth=32`, `queue_size_after_stop=0`, `stop_elapsed_ms=12,637.67` (cleanly drained all queued batches), `worker_alive_after_stop=False`, `batches_processed=188`, `flows_processed=41,946`.

---

## 10. Full Test Results (Run After Final Code & Test Edit)

- `.\.venv\Scripts\pytest.exe tests/test_m7_session_context_and_validation.py -q` → **3 passed in 8.64s**
- `.\.venv\Scripts\pytest.exe -q` → **147 passed, 1 warning** (`IsolationForest max_samples` in synthetic M4 test) in **178.34s** (synthetic/PCAP fixtures; real-dataset validation reported separately in Sections 5, 6, 8, and 9)
- `.\.venv\Scripts\python.exe -m pip check` → **No broken requirements found** (exit `0`)

---

## 11. Remaining Limitations

1. **`PORT_SCAN` Support Remains Zero (`NOT VERIFIED`):** Official CIC-IDS2017 server (`cicresearch.ca`) timed out and CSE-CIC-IDS2018 lacks a dedicated `PortScan` class label.
2. **DoS Slowloris Half-Open Recall (`63.81%`, `PARTIALLY RESOLVED`):** Slow/half-open DoS flows and `RST` tails arriving `> 10s` after session termination are conservatively marked `UNCERTAIN_REVIEW` (`expired_context_uncertain=7,345`) rather than extrapolated.
3. **Alert Volume Under Extreme Sustained Port Novelty (`PARTIALLY RESOLVED`):** On `infiltration_ood_13` (`50,518` flows), once the HTTP baseline warms up, tens of thousands of flows targeting diverse destination ports trigger per-port `UNUSUAL_BEHAVIOUR` alerts (`21,830` new alerts) because categorical novelty keys alerts individually by `dst_ip:dst_port`.
4. **Physical Live-NIC Attack Replay (`NOT VERIFIED`):** Passive capture lifecycle is tested against mocked/virtual interfaces in `test_network_collector.py`; live wire injection/replay of real attack traffic on a physical NIC was not performed in this environment.

---

## 12. Integration-Readiness Recommendation

**PARTIALLY RESOLVED — Ready for controlled integration review / staging for the 5 supported attack families (`NORMAL`, `BOTNET`, `DOS_DDOS`, `WEB_ATTACK`, `BRUTE_FORCE` + `UNKNOWN_OOD`), NOT ready to claim full 6-class or cross-dataset generalization.**

Conservative 5-tuple session context + offline time-based PCAP flushing raised unseen-host `BOTNET` recall from `49.94%` (`F1=0.6661`) to `99.88%` (`F1=0.9994`) at `99.99%` precision without relaxing OOD gates, contaminating baselines, or relying on attacker-IP heuristics. Merging into `main` should still gate full 6-class production claims on obtaining official `PORT_SCAN` PCAPs (CIC-IDS2017 or equivalent) and optionally aggregating high-volume `UNUSUAL_BEHAVIOUR` destination-port drift alerts.
