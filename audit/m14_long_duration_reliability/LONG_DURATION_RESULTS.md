# NetSentinel AI 2.0 — M14 Long-Duration Passive Monitoring Results

**Branch:** `feature/martin-long-duration-reliability`  
**Runner Tooling:** `scripts/run_extended_pilot.py` (enhanced in M14 with per-batch `inference_latency_ms` and per-verdict / per-origin incident breakdowns).

---

## 1. Environmental & Power Audit Prior to Soak Execution

Direct WMI / ACPI / power-plan inspection before attempting Phase 1 unattended soaks:
- `Win32_Battery`: `BatteryStatus = 1` (`Discharging`), `EstimatedChargeRemaining = 31%` (declined from `38%` at M13 close -> `34%` at M14 start -> `31%`), `EstimatedRunTime = 89 min`.
- `root\wmi BatteryStatus`: `PowerOnline = False`, `Charging = False`, `Discharging = True`.
- `powercfg /q SCHEME_CURRENT SUB_SLEEP`: DC sleep timeout index = `0x00000a8c` (`2,700s` = `45 minutes`).
- **Operator Confirmation (`ask_question`):** Operator explicitly instructed proceeding with documenting the `PowerOnline=False / 31% battery` blocker rather than waiting for AC charging.

---

## 2. Phase 1 Duration Summary Matrix

| Capture Window | Status | Actual Duration | Packets (`Cap / Drop`) | Flows / Batches (`Drop`) | Blocker / Environment Details |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`30-Minute` Genuine `Wi-Fi` Soak (`1,800s`)** | **BLOCKED** | Not executed | — | — | `PowerOnline=False`, `31%` discharging battery, DC sleep `2,700s`. User declined plugging AC power right now. |
| **`60-Minute` Genuine `Wi-Fi` Soak (`3,600s`)** | **BLOCKED** | Not executed | — | — | Exceeds DC sleep timer (`45m`), remaining battery capacity, and interactive session budget on battery power. Not claimed or extrapolated. |
| **M14 `180.44s` Live `Wi-Fi` Acquisition** | **PASS** | `180.44s` | `5,040 / 0` | `223 / 117 (0 drop)` | Zero packet/capture errors (`capture_errors=0`); fed byte-for-byte into Phase 2 comparison (`003`, `005`, `004`). |
| **M13 Baseline `300.01s` Live `Wi-Fi` Soak *(Reference)*** | **PASS** | `301.36s` wall | `24,122 / 0` | `305 / 184 (0 drop)` | `queue_hwm=1`, `0` degraded intervals, peak `304.77 MB` WS, `57.203s` CPU, `13.31 ms` shutdown, `48` incidents & `2` scopes persisted across restart. |

---

## 3. Pipeline Inference Latency Added in M14 (`detection/pipeline.py`)

`NetSentinelPipeline` now tracks bounded `deque(maxlen=256)` batch execution timing (`last_batch_latency_ms`, `mean_batch_latency_ms`, `p95_batch_latency_ms`, `max_batch_latency_ms`), exposed natively via `get_queue_telemetry()`, `get_dashboard_snapshot()`, and `scripts/run_extended_pilot.py` checkpoints:

| Evaluated Model on Identical `223`-Flow Live `Wi-Fi` Stream (`117` batches) | Wall Duration (`s`) | Mean Batch Latency (`ms`) | P95 Batch Latency (`ms`) | Max Batch Latency (`ms`) |
| :--- | ---: | ---: | ---: | ---: |
| `candidate_003_cse2018_l3` | `27.161` | `230.600` | `265.435` | `323.529` |
| `candidate_005_cse2018_l3_cal` | `21.576` | `182.922` | `206.109` | `234.791` |
| `candidate_004_cse2018_l3_dos` *(reference)* | `21.470` | `181.875` | `206.003` | `228.625` |

Candidate `003` adds `+47.68 ms` mean latency (`+26%`) vs `005` primarily due to its larger `1.93 MB` `isolation_forest.joblib` artifact (`~4.5x` larger than `005`'s `427 KB` Isolation Forest), while still sustaining well above live `Wi-Fi` packet-to-flow emission rates (`0` drops).
