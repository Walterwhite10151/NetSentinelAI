# NetSentinel AI 2.0 — M15 30-Minute Live AC Soak Results (`1,800s`)

**Run Profile:** `candidate_004_cse2018_l3_dos` (unmodified default bundle)  
**Interface & Mode:** `Wi-Fi`, passive-only `DashboardMode.LIVE` (`NO` DEMO fallback)  
**Power & Sleep Controls:** AC online (`PowerOnline=True`, charging `29% -> 66%`), `0` AC-offline intervals, Win32 `SetThreadExecutionState` sleep guard active (`keep_awake_active=True`, preventing Windows `900s` AC standby without modifying user power settings)  
**Status:** **`PASS`**

---

## 1. Execution Summary

| Metric | Measured Result |
| :--- | :--- |
| **Requested / Actual Wall Duration** | `1,800.0s` / **`1,800.85s`** (`60` x `30s` checkpoints, `interrupted=False`) |
| **Packets Captured / Processed / Collector Drops** | `12,214` / `12,214` / **`0`** (`0.000%` NIC/queue packet drop) |
| **Flows Emitted / Pipeline Processed** | `2,114` / `2,113` |
| **Batches Submitted / Processed / Dropped** | `1,240` / `1,240` / **`0`** (`queue_high_water_mark = 1`) |
| **Degraded Monitoring Intervals / Processing Errors** | `0` / `0` |
| **Capture Errors Seen / Post-Stop State** | `[]` / `stopped` |
| **Batch Latency (`ms`)** | Final checkpoint: `last = 84.889`, `mean = 89.116`, `p95 = 108.331`, `max = 169.748` *(max running checkpoint stats across all `60` samples: mean `102.523`, p95 `134.817`, abs max `375.755`)* |
| **Process Memory (`MB`)** | Working Set: start `303.96`, mid `109.16`, min `107.55`, **peak `305.02`**, end `271.58`; Private Bytes: `968.47 -> 976.28` |
| **Cumulative CPU Time** | `121.875s` over `1,800.85s` (`6.77%` of 1 core; `~0.56%` across 12 logical threads) |
| **Shutdown Drain & Thread Hygiene** | **`10.43 ms`**, remaining threads: `["MainThread"]` |

---

## 2. Device Baselines, Warm-Up Progression, and Persistence

| Observed Scope | Identity Classification | Warm-Up Transition | Final Observed Safe Flows | Stored Anomalies | Final Status |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `Wi-Fi` | `unverified_midstream_fallback` *(interface scope)* | Reached `READY` at **`360.40s`** | `657` | `50` *(bounded rolling log)* | `READY` |
| `mac:a8:93:4a:0d:1a:9b` | `mac_derived` *(never verified physical ownership)* | Remained below `200`-flow gate | `31` | `0` | `WARMING_UP` |

### SQLite Incident & Baseline Verification (`scripts/manage_db.py`)
- **`PRAGMA quick_check`:** `ok=True` on both `extended_incidents.db` and `extended_baseline.db`.
- **SQLite Disk Footprint (Post-Close Checkpoint):**
  - Incidents DB: `2,039,808 bytes` (`~1.95 MB`; `wal_bytes=0`, query latency `1.431 ms`, `4` active indexes).
  - Baseline DB: `163,840 bytes` (`~0.16 MB`; `wal_bytes=0`, `tracked_scopes=2`, `ready_baselines=1`, `warmup_sample_rows=31`, `anomaly_event_rows=50`).
- **Restart Reload Check (`auto_start_capture=False`):** Reloaded **`238` deduplicated incidents** (`979` total non-normal flow occurrences) and `2` device scopes cleanly.

---

## 3. Incident Breakdown Across `2,113` Processed Live Flows (`979` Non-Normal Occurrences; `1,134` / `53.67%` `NORMAL`)

| Classification | Deduplicated DB Incidents | Total Flow Occurrences | % of `2,113` Processed Flows | Origin Breakdown (`Occurrences`) |
| :--- | :---: | :---: | :---: | :--- |
| `MALICIOUS` | `32` | `54` | **`2.556%`** *(unlabelled LAN)* | `40` `direct_ml`, `14` `session_context_inherited` |
| `UNCERTAIN_REVIEW` | `138` | `312` | `14.766%` | `121` `direct_ml`, `155` `session_context_inherited`, `36` `uncertain_missing_context` |
| `UNUSUAL_BEHAVIOUR` | `56` | `595` | `28.159%` | `555` `direct_ml`, `40` `session_context_inherited` |
| `UNKNOWN_OOD` | `12` | `18` | `0.852%` | `11` `direct_ml`, `7` `session_context_inherited` |
| **Total Non-Normal** | **`238`** | **`979`** | `46.332%` | `727` `direct_ml`, `216` `session_context_inherited`, `36` `uncertain_missing_context` |

> **Key Finding:** Stability, capture reliability, zero drops, memory containment, and warm-up completion succeeded completely over `30 minutes`. However, the unmodified default **`candidate_004`** model produced `54` (`2.556%`) confirmed `MALICIOUS` alerts on normal ambient Wi-Fi traffic, exceeding the `< 1.0%` false-alarm gate.
