# NetSentinel AI 2.0 — Known Limitations & Deployment Blockers (M9)

> **Milestone**: M9 — Model Selection, Generalization and Operational Readiness  
> **Overall Status**: **Controlled Local Staging / Research Pilot Only** — **NOT** cleared for unattended production deployment.

---

## 1. Blocked / Unverified Capabilities

| ID | Limitation | Evidence & Impact | Status |
|---|---|---|---|
| **LIM-01** | **`PORT_SCAN` has zero verified evaluation support** | Neither `cse2018_l3_v2\test.npz` (`support=0`) nor acquired CSE-CIC-IDS2018 PCAPs contain official `PORT_SCAN`-labeled traffic. Even though the 6-class label contract includes `PORT_SCAN`, real `PORT_SCAN` detection precision/recall is completely unknown. | **Blocked by unavailable data or hardware** |
| **LIM-02** | **No live privileged NIC packet-capture verification** | No Npcap / raw `CAP_NET_RAW` capture session against live network traffic was executed in this environment (`scapy` live NIC sniffing remains runtime-untested under actual traffic burst on a live host NIC; only PCAP replay and mocked `PermissionError` denial were tested). | **Blocked by unavailable data or hardware** |
| **LIM-03** | **No real CIC-IDS2017 cross-dataset generalization check** | No CIC-IDS2017 PCAP/CSV files are provisioned in `D:\NetSentinelDatasets\`. All genuine evaluations reflect selected days/hosts from CSE-CIC-IDS2018 only. | **Blocked by unavailable data or hardware** |
| **LIM-04** | **Low `Brute Force` & `WEB_ATTACK` holdout diversity** | On `cse2018_l3_v2\test.npz`, `FTP-BruteForce` has only `n=12` and `Brute Force -Web` has `n=30`. Independent PCAP validation covers Web attacks (`414` flows, 1 day/victim `.28`), not SSH/FTP Brute Force PCAP replay separately. | **Partially verified** |

---

## 2. Model & Generalization Limitations

| ID | Limitation | Quantitative Evidence | Affected Candidate(s) |
|---|---|---|---|
| **LIM-05** | **Uncalibrated `rf_binary` & low threshold on `c004`** | `c004/manifest.json` reports `rf_binary: calibrated=false (uncalibrated_fallback, requested_method=none)` and `attack_threshold=0.22` (`0.26` multiclass). Drives `26` FPs on `botnet_host_29` Normal flows (`8.67x` vs `c003`'s `3`) and `6` FPs on `normal_preattack_26a` (`c003=0`). | `candidate_004` |
| **LIM-06** | **Slowloris blind spot on `c003` & host overlap nuance on `c004`** | `c003` achieves only `13.53%` operational recall on `dos_25` Slowloris (`2,489` overconfident `P(Normal)>=0.90` FNs) and `22.34%` on `v2/test`. `c004` jumps to `92.55%` on `dos_25`, but `dos_25` shares victim host `172.31.69.25` across temporal splits used to train `c004`; on strictly unseen `v2/test` Slowloris, `c004` achieves `59.02%` (`256` overconfident `NORMAL` misses). | Both (`c003` severe, `c004` moderate) |
| **LIM-07** | **`UNUSUAL_BEHAVIOUR` cold-start / enterprise drift storm** | On `infiltration_ood_13` (`50,518` flows on unseen host `.13`), `c003` flagged `48,584` (`96.2%`) and `c004` flagged `44,906` (`88.9%`) as `UNUSUAL_BEHAVIOUR` (`NORMAL -> UNUSUAL_BEHAVIOUR`), generating massive anomaly alert volume until device baselines stabilize or threshold (`local_drift_z_threshold`) is tuned. | Both (`DetectionEngine` / baseline) |
| **LIM-08** | **Heavy reliance on `SessionContextTracker` for asymmetric TCP flows** | On `botnet_host_29`, `Direct ML` catches only `49.94%` (`c003`) / `49.93%` (`c004`) because `14,884` reverse 1-packet `FIN/ACK` fragments appear indistinguishable from normal teardown in isolation; overall `~99.86–99.88%` recall relies `50%` on bounded bidirectional `SessionContextTracker` inheritance. | Both |
| **LIM-09** | **No automated `c004` bundle discovery in repo checkout** | `ModelManager.discover_bundles()` scans `("models/v2", "models")` relative to CWD and ranks `("candidate_003", "candidate_002", "candidate_001")`. Real bundles live outside Git on `D:\NetSentinelDatasets\models\v2\`, so default startup without `--bundle` / explicit path falls back safely to baseline-only (`unavailable-baseline-only`). | Deployment packaging |

---

## 3. Pipeline & Resource Constraints

| ID | Limitation | Measured Evidence | Status |
|---|---|---|---|
| **LIM-10** | **CPU-bound single-worker inference throughput (~212–313 flows/s async)** | End-to-end async pipeline sustains `212.43–312.51 flows/s` (`p50 ~1.3–2.2 ms/flow` per batch in offline mode, higher per-flow overhead when running full RF+XGB+IF+baseline+SQLite in worker). Unpaced synchronous bursts (`>~300 flows/s` exceeding `max_pending_batches`) drop batches into `DEGRADED MONITORING`. | Operational capacity limit |
| **LIM-11** | **Streamlit live UI server interactive rendering not end-to-end browser-driven in M9** | `dashboard/service.py`, `compute_overview_metrics()`, `dashboard/app.py` imports, and degraded-warning lifecycle are verified programmatically and by pytest; interactive browser Playwright visual pass against running Streamlit under real live NIC traffic remains unexecuted. | **Not verified** |
| **LIM-12** | **Memory footprint (~0.78–1.57 GB private/working set across sklearn/XGB bundles)** | Measured via `K32GetProcessMemoryInfo`: baseline script start `263 MB` working set (`930 MB` private commit), peak `1,421 MB` working set during back-to-back PCAP+model audit, ~`778 MB` steady async pipeline working set (`~1.5 GB` private). Low-RAM hosts (`<= 2 GB`) should run baseline-only or enforce tight process limits. | Hardware planning note |
