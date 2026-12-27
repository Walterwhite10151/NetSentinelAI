# NetSentinel AI 2.0 — M13 Long-Duration Live Monitoring Report

**Interface:** Windows 11 `Wi-Fi` (`Windows-11-10.0.26300-SP0`, Npcap passive Scapy backend)  
**Model Profile Used:** `candidate_004_cse2018_l3_dos` (`2.0.0-cse2018-l3-dos-004`, default preserved)  
**Runner Tooling:** `scripts/run_extended_pilot.py`

---

## 1. Test Duration Matrix & Honest Blocker Accounting

| Target Run | Status | Observed Duration | Packets (Cap / Proc / Drop) | Flows / Batches (Drop) | Blocker / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **M13 Extended Live Run (`5-minute`)** | **PASS** | `301.36s` wall (`300.01s` final cp) | `24,122 / 24,122 / 0` | `305 / 184 (0 drop)` | Executed cleanly on live LAN `Wi-Fi`; zero drops, `13.31 ms` shutdown. |
| **30-Minute Live Capture (`1,800s`)** | **BLOCKED** | Not executed | — | — | System running on discharging laptop battery (`BatteryStatus=1`: `45%` pre-run dropping to `38%` after `300s`, `-7%` per `5m` under Balanced plan) plus interactive turn execution limits. Standalone AC-ready runner `scripts/run_extended_pilot.py` delivered for operator execution on AC power. |
| **60-Minute Live Capture (`3,600s`)** | **BLOCKED** | Not executed | — | — | Same hardware power & interactive turn budget constraint (`3,600s` + `1,800s` requires AC-plugged unattended soak). Not fabricated or extrapolated from the `300s` run. |
| **Offline PCAP Stress Reference (M12)** | **PASS *(Separate from Live)*** | `14.057s` | — | `3,556` flows (`252.97/s`) | Measured separately on CSE-2018 `.28` PCAP (`p50=451.11 ms`, `p95=606.25 ms`, `p99=642.15 ms`, peak `346.03 MB` WS). |

---

## 2. Genuine `300.01s` Passive `Wi-Fi` Time-Series Telemetry

| Elapsed (`s`) | Pkts Cap / Drop | Flows (`Emit / Pipe`) | Batches (`Sub / Proc / Drop`, HWM) | Active Scopes | Incidents (`Mal / Rev / Anom`) | Working Set (`MB`, Peak `MB`) | Cum CPU (`s`) | Base / Inc WAL (`B`) |
| ---: | :--- | :--- | :--- | ---: | :--- | :--- | ---: | :--- |
| `30.00` | `5,779 / 0` | `36 / 34` | `18 / 18 / 0` (`1`) | `2` | `13` (`3 / 10 / 0`) | `304.20` (`304.20`) | `8.375` | `379,072` / `609,792` |
| `60.06` | `10,465 / 0` | `66 / 65` | `39 / 38 / 0` (`1`) | `2` | `19` (`3 / 15 / 1`) | `304.60` (`304.60`) | `16.344` | `959,992` / `865,232` |
| `90.20` | `14,778 / 0` | `81 / 81` | `53 / 53 / 0` (`1`) | `2` | `22` (`3 / 18 / 1`) | `304.75` (`304.75`) | `22.781` | `1,388,472` / `992,952` |
| `120.25` | `18,265 / 0` | `145 / 145` | `82 / 82 / 0` (`1`) | `2` | `29` (`3 / 25 / 1`) | `297.32` (`304.77`) | `31.703` | `2,072,392` / `1,396,712` |
| `150.32` | `19,984 / 0` | `168 / 166` | `99 / 98 / 0` (`1`) | `2` | `33` (`4 / 26 / 3`) | `204.02` (`304.77`) | `36.469` | `2,529,712` / `1,672,752` |
| `180.45` | `23,615 / 0` | `182 / 182` | `113 / 113 / 0` (`1`) | `2` | `37` (`4 / 27 / 6`) | `162.41` (`304.77`) | `42.266` | `2,978,792` / `1,862,272` |
| `210.53` | `23,698 / 0` | `226 / 225` | `129 / 128 / 0` (`1`) | `2` | `38` (`5 / 27 / 6`) | `106.52` (`304.77`) | `45.422` | `3,666,832` / `1,952,912` |
| `240.70` | `23,846 / 0` | `253 / 253` | `148 / 148 / 0` (`1`) | `2` | `40` (`5 / 29 / 6`) | `106.56` (`304.77`) | `49.688` | `4,120,032` / `2,220,712` |
| `270.76` | `23,934 / 0` | `283 / 283` | `166 / 166 / 0` (`1`) | `2` | `42` (`5 / 31 / 6`) | `106.63` (`304.77`) | `53.469` | `4,120,032` / `2,566,792` |
| `300.01` | `24,122 / 0` | `305 / 305` | `184 / 184 / 0` (`1`) | `2` | `44` (`5 / 33 / 6`) | `106.95` (`304.77`) | `57.203` | `4,120,032` / `2,690,392` |

---

## 3. Shutdown, SQLite Checkpoint & Restart Behavior

- **Degraded Monitoring Intervals:** `0 / 10` (`queue_high_water_mark = 1`, `capture_errors_seen = []`, `processing_errors = 0`).
- **Memory & Thread Discipline:** Working set peaked at `304.77 MB` (`969.64 MB` private bytes) across `24,122` packets with `5` active threads, then settled smoothly on stop: `post_stop_capture_state = "stopped"`, `shutdown_ms = 13.31 ms`, `threads_after_shutdown = ["MainThread"]`.
- **SQLite Post-Close Metrics & Restart Recovery:**
  - Closing flushed all WAL buffers (`wal_bytes = 0` on both DBs):
    - Incident DB: `417,792 B` DB + `32,768 B` SHM (`total = 450,560 B`), `48` stored incidents (`44` in-run + `4` flushed on stop), query latency `0.685 ms`.
    - Baseline DB: `114,688 B` DB + `32,768 B` SHM (`total = 147,456 B`), `tracked_scopes = 2`, `warmup_sample_rows = 172`, `anomaly_event_rows = 0`.
  - Clean reload in a second `DashboardDataService` instance restored **`48` incidents** and **`2` device scopes** (`"Wi-Fi"`, `"mac:a8:93:4a:0d:1a:9b"`) with zero errors.

---

## 4. Operator Command for `30-Minute` / `60-Minute` AC-Powered Runs

When running on AC power, operators can execute full `30-minute` or `60-minute` local soak tests cleanly via:
```powershell
.\.venv\Scripts\python.exe scripts/run_extended_pilot.py `
  --interface "Wi-Fi" `
  --models-root "<PATH_TO_MODELS_V2>" `
  --model-profile candidate_004_cse2018_l3_dos `
  --output-dir data/extended_pilot_30m `
  --duration-minutes 30 `
  --sample-interval-sec 30
```
