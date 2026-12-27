# NetSentinel AI 2.0 — M15 60-Minute Live AC Soak Results (`3,600s`)

**Run Profile:** `candidate_004_cse2018_l3_dos` (unmodified default bundle)  
**Interface & Mode:** `Wi-Fi`, passive-only `DashboardMode.LIVE` (`NO` DEMO fallback)  
**Power & Sleep Controls:** AC online (`PowerOnline=True`, charging `67% -> 98%`), `0` AC-offline intervals, Win32 `SetThreadExecutionState` sleep guard active (`keep_awake_active=True`)  
**Status:** **`PASS`** *(within `<= 1.0%` drop bound; organic traffic burst triggered explicit `degraded_monitoring=True` signaling)*

---

## 1. Independent Execution Summary (Measured Directly over `3,601.97s` — Zero Extrapolation)

| Metric | Measured Result |
| :--- | :--- |
| **Requested / Actual Wall Duration** | `3,600.0s` / **`3,601.97s`** (`120` x `30s` checkpoints, `interrupted=False`) |
| **Packets Captured / Processed / Collector Drops** | `270,476` / `270,476` / **`0`** (`0.000%` NIC/queue packet drop) |
| **Flows Emitted / Pipeline Processed** | `9,312` / `9,221` *(loss = `91` flows = **`0.977% <= 1.0%`**)* |
| **Batches Submitted / Processed / Dropped** | `4,307` / `4,302` / **`5`** (`0.116%` batches; `queue_high_water_mark = 32`) |
| **Degraded Monitoring Intervals / Processing Errors** | `62` *(surfaced explicitly after `1,772.72s` burst until shutdown)* / `0` |
| **Capture Errors Seen / Post-Stop State** | `[]` / `stopped` |
| **Batch Latency (`ms`)** | Final checkpoint: `last = 86.623`, `mean = 117.364`, `p95 = 192.074`, `max = 860.497` *(burst-window max checkpoint stats: mean `225.241`, p95 `672.919`, abs max `2,457.846`)* |
| **Process Memory (`MB`)** | Working Set: start `302.50`, min `85.12`, mid `285.11`, **peak `304.27`**, end **`192.61`**; Private Bytes: `967.76 -> 1,015.21` |
| **Cumulative CPU Time** | `580.516s` over `3,601.97s` (`16.12%` of 1 core; `~1.34%` across 12 logical threads) |
| **Shutdown Drain & Thread Hygiene** | **`27.41 ms`**, remaining threads: `["MainThread"]` |

---

## 2. Organic Burst Saturation & Telemetry Time Series

Between checkpoints `57` (`1,742.64s`) and `58` (`1,772.72s`), live Wi-Fi traffic spiked cleanly by `+15,144` packets and `+488` flows within one `30s` interval while batch latency peaked at `2,457.85 ms`, filling the `32`-batch bounded pipeline queue:

| Checkpoint (`t`) | Packets | Flows Emitted / Processed | Batches Dropped | Queue HWM | `degraded_monitoring` | Working Set (`MB`) | Mean / p95 Latency (`ms`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `cp 0` (`30.01s`) | `2,248` | `11 / 11` | `0` | `1` | `False` | `302.50` | `87.15 / 90.10` |
| `cp 11` (`360.46s`) | `4,423` | `425 / 423` | `0` | `1` | `False` | `121.25` | `85.00 / 101.12` |
| `cp 57` (`1,742.64s`) | `63,330` | `2,775 / 2,750` | `0` | `10` | `False` | `127.48` | `177.94 / 544.28` |
| **`cp 58` (`1,772.72s`)** | `78,474` | `3,263 / 3,172` | **`5`** | **`32`** | **`True`** | `126.15` | `225.24 / 631.71` |
| `cp 60` (`1,832.79s`) | `86,563` | `3,693 / 3,602` | `5` | `32` | `True` *(latched until ack)* | `285.11` | `175.07 / 464.68` |
| `cp 119` (`3,600.00s`) | `270,476` | `9,312 / 9,221` | `5` | `32` | `True` | `192.61` | `117.36 / 192.07` |

**Key Reliability Observation:** After the `t=1,772.72s` overload event, NetSentinel AI processed another **`+186,306` packets and `+6,049` flows over the remaining `30 minutes` with zero additional drops** while keeping `degraded_monitoring=True` latched across all `62` post-overflow intervals so transient drops were never hidden.

---

## 3. Baselines, Restart Check, and `9,221`-Flow Verdict Breakdown

- **Baselines (`manage_db.py verify`):** `PRAGMA quick_check: ok=True`. `Wi-Fi` reached **`READY` at `360.46s`** finishing with **`2,942` observed safe flows** (`50` stored anomalies); `mac:a8:93:4a:0d:1a:9b` reached `186` observed safe flows (`WARMING_UP`, `14` shy of `200`).
- **SQLite Growth & Restart Fidelity:** Incident DB grew to **`8,134,656 bytes` (`7.76 MB`, `wal_bytes=0`, query latency `5.139 ms`)** holding **`963` deduplicated incidents** totaling **`3,307` non-normal flow occurrences** (`5,914` = `64.14%` `NORMAL`). Note that `DashboardDataService` intentionally bounds the active dashboard snapshot window to `250` recent incidents (`reloaded_incidents=250`), while all `963` rows remain preserved in SQLite.

| Classification | Deduplicated DB Incidents | Total Flow Occurrences | % of `9,221` Processed Flows | Origin Breakdown (`Occurrences`) |
| :--- | :---: | :---: | :---: | :--- |
| `MALICIOUS` | `195` | `395` | **`4.284%`** *(unlabelled LAN)* | `309` `direct_ml`, `86` `session_context_inherited` |
| `UNCERTAIN_REVIEW` | `529` | `1,209` | `13.111%` | `474` `direct_ml`, `670` `session_context_inherited`, `65` `uncertain_missing_context` |
| `UNUSUAL_BEHAVIOUR` | `158` | `1,607` | `17.428%` | `1,489` `direct_ml`, `118` `session_context_inherited` |
| `UNKNOWN_OOD` | `81` | `96` | `1.041%` | `88` `direct_ml`, `8` `session_context_inherited` |
| **Total Non-Normal** | **`963`** | **`3,307`** | `35.864%` | `2,360` `direct_ml`, `882` `session_context_inherited`, `65` `uncertain_missing_context` |
