# NetSentinel AI 2.0 — Resource & Performance Budget

**Target Pilot Machine Profile Measured:** Windows 11 (`Windows-11-10.0.26300-SP0`), `12` logical CPU cores, `6.83 GB` physical RAM, Python `3.14.5`.  
All measurements below were captured directly using `psutil` / Windows process metrics and SQLite file inspections during M12 verification runs. Live NIC measurements and offline PCAP burst stress benchmarks are reported separately.

---

## 1. Idle & Per-Bundle Memory Footprint

| Component / Profile | Load Time (`ms`) | Working Set Before -> After (`MB`) | Delta Working Set (`MB`) | Private Bytes After (`MB`) |
| :--- | :--- | :--- | :--- | :--- |
| Idle Python + Imports (`baseline` baseline state) | — | `196.78` (`196.78` peak) | — | `863.90` |
| Load `candidate_003_cse2018_l3` | `935.70` | `197.00 -> 236.01` | `+39.01` | `903.77` |
| Load `candidate_004_cse2018_l3_dos` | `678.21` | `204.47 -> 234.74` | `+30.27` | `902.07` |
| Load `candidate_005_cse2018_l3_cal` | `682.27` | `208.84 -> 236.18` | `+27.34` | `903.81` |

---

## 2. Genuine Passive `Wi-Fi` Live Monitoring (`180.35s` Sustained Run)

**Configuration:** `Wi-Fi` interface, `candidate_004_cse2018_l3_dos`, SQLite incident & baseline persistence active, `30s` checkpoint polling (`196.34s` total wall time including startup/shutdown).

| Elapsed (`s`) | Packets (Cap / Proc / Drop) | Flows (Emit / Pipe) | Queue HWM | Active Devices | Incidents (`Mal / Rev / Anom`) | Working Set (`MB`) | Private (`MB`) | Cum CPU (`s`) | Threads | Incident WAL (`B`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `30.10` | `212 / 211 / 0` | `11 / 10` | `1` | `2` | `3` (`0 / 3 / 0`) | `282.55` | `947.57` | `1.766` | `5` | `164,832` |
| `60.15` | `450 / 450 / 0` | `56 / —` | `—` | `—` | `10` (`1 / 9 / 0`) | `283.61` | `948.68` | `6.594` | `5` | `502,672` |
| `90.20` | `552 / 552 / 0` | `83 / —` | `—` | `—` | `13` (`1 / 12 / 0`) | `283.98` | `948.89` | `10.094` | `5` | `745,752` |
| `120.25` | `734 / 734 / 0` | `121 / —` | `—` | `—` | `18` (`1 / 17 / 0`) | `284.48` | `949.03` | `15.578` | `5` | `1,054,752` |
| `150.30` | `803 / 803 / 0` | `151 / —` | `—` | `—` | `22` (`2 / 20 / 0`) | `277.21` | `949.06` | `19.562` | `5` | `1,244,272` |
| `180.35` | `895 / 895 / 0` | `170 / 170` | `—` | `2` | `24` (`2 / 22 / 0`) | `259.54` (`284.56` peak) | `949.27` | `22.250` | `5` | `1,310,192` |

**Post-Stop & Restart Totals:**
- `post_stop_capture_state`: `"stopped"` (`shutdown_ms = 10.53 ms`, `degraded_sample_intervals = 0`, `threads_after_shutdown = ["MainThread"]`).
- Final flushed reload counts: `reloaded_incidents_after_restart = 26`, `reloaded_devices_after_restart = 2`.
- `incident_db`: `237,568 B` DB + `32,768 B` SHM (`total = 270,336 B`), `stored_incidents = 26`, `query_latency_ms = 0.343`, `4` indexes (`idx_incident_history_id`, `idx_incident_history_last_seen`, `idx_incident_history_seq`, `sqlite_autoindex_incident_history_1`).
- `baseline_db`: `102,400 B` + `32,768 B` SHM (`total = 135,168 B`), `tracked_scopes = 2`, `ready_baselines = 0`, `warmup_sample_rows = 128`.
- **Memory Trend:** Working set plateaued around `~283–284.5 MB` (`284.56 MB` peak) and settled at `259.54 MB` after GC/idle, showing no unbounded RAM leak across `180.35s` of continuous live `Wi-Fi` monitoring.

---

## 3. Offline PCAP Burst Throughput & Archival Benchmark

**Source:** Held-out CSE-CIC-IDS2018 PCAP (`Thursday-22-02-2018_UCAP172.31.69.28.pcap`), `3,556` flows, batch size `128`, tight retention limit (`max_incidents = 25`):

- **Wall Duration:** `14.057s` (`12.797s` CPU time)
- **Throughput:** `252.97 flows/sec`
- **Batch Latency (`128` flows/batch):** `mean = 502.04 ms`, `p50 = 451.11 ms`, `p95 = 606.25 ms`, `p99 = 642.15 ms`, `max = 1,043.35 ms`
- **Memory:** `323.08 MB -> 345.23 MB` Working Set (`346.03 MB` peak)
- **Bounded Overflow Archival (`max_incidents = 25`):** `stored_incidents = 25`, `archived_incidents = 14` (`incidents_archive_20261227.jsonl`, `94,750 B`), `eviction_skipped = 0`, `persistence_errors = 0`, `query_latency_ms = 0.114`, `retention_warning = null`
- **Shutdown:** `9.88 ms`, `threads_after_shutdown = ["MainThread"]`

---

## 4. Recommended Controlled Pilot Operating Limits

| Resource / Parameter | Safe Pilot Budget | Enforcement / Monitoring Mechanism |
| :--- | :--- | :--- |
| **Host RAM Working Set** | `< 450 MB` pipeline + Streamlit UI (leaves headroom on `6.83 GB` Windows 11 host) | Measured `284.56 MB` peak live; `346.03 MB` peak PCAP burst. Close heavy background browsers during pilot runs. |
| **Sustained Flow Rate** | `<= 150–250 flows/sec` (`~1` batch/`500 ms` avg) | Above `~253 flows/sec` sustained, bounded batch queue (`max_pending_batches=32`) saturates and surfaces explicit `Degraded Monitoring`. |
| **Active SQLite Incidents (`max_incidents`)** | `1,000` active rows (default) with `--archive-dir` enabled | Keeps dashboard queries sub-millisecond (`0.11–0.34 ms`); overflow automatically streams full JSONL records before pruning active SQLite rows. |
| **Dashboard Alert Display** | Configurable page size (e.g., `10` alerts/page on `Threat Detection`) | UI pagination avoids DOM lag even when >100 active alerts/incidents accumulate. |
| **Database WAL Checkpoint / Disk Budget** | Monitor `incident_wal_bytes` (`~1.31 MB` observed at `180s`) + periodic `manage_db.py backup` | `close()` checkpoints WAL cleanly; offline `manage_db.py archive --apply` prevents unbounded archival growth. |
