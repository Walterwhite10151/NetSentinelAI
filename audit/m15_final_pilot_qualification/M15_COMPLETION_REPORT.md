# NetSentinel AI 2.0 — M15 Completion Report (AC-Powered Extended Soak & Final Pilot Qualification)

**Branch:** `feature/martin-final-pilot-qualification`  
**Base Branch & Commit:** `feature/martin-long-duration-reliability` (`65246ce92483fc6fccf90e9f3ef773fd1d362931`)  
**Untouched `main` Commit:** `7095b0f71714832cfb02b795c801f24abb4d3158`  
**Default Model Preserved:** `candidate_004_cse2018_l3_dos`  
**Final Decision:** **B — Ready with restrictions**

---

## 1. Executive Summary

Milestone **M15** closed the primary M13/M14 long-duration validation gap under genuine AC power: both **30-minute (`1,800.85s`)** and **60-minute (`3,601.97s`)** passive Windows `Wi-Fi` captures executed cleanly on live traffic with AC charging active throughout (`0` AC-offline intervals), bounded peak working set (`304.27–305.02 MB <= 500 MB`), `PRAGMA quick_check: ok`, clean restarts, and clean worker teardown (`10.43–27.41 ms`, `["MainThread"]`).

M15 also revealed two vital operational findings that directly govern deployment readiness:
1. During the 60-minute live soak (`270,476` packets / `9,312` flows), a genuine live traffic burst at `1,772.72s` saturated the `32`-batch queue (`5` batches / `91` flows = `0.977%` dropped), proving end-to-end **non-silent overload visibility** (`degraded_monitoring=True` remained latched for all remaining `62` checkpoints with zero further drops).
2. In the warmed-baseline live comparison (`883` identical `Wi-Fi` flows spanning `WARMING_UP -> READY`), **`candidate_003_cse2018_l3`** maintained overall confirmed `MALICIOUS` burden `< 1.0%` (**`0.906%`**, `10.42%` review), whereas **`candidate_005_cse2018_l3_cal`** rose to **`1.359%` (`12/883`; `2.00%` warmed)** with `33.75%` review, and unmodified default **`candidate_004_cse2018_l3_dos`** reached **`6.455%`** (`2.56%` in 30m soak, `4.28%` in 60m soak).

---

## 2. Phase-by-Phase M15 Matrix

| Phase | Outcome & Measured Evidence | Status |
| :--- | :--- | :--- |
| **Phase 1 — Environment Preflight** | Confirmed `PowerOnline=True`, `Charging=True`, `AC STANDBYIDLE=900s (15m)`, `HIBERNATEIDLE=10,800s`, `6.83 GB` RAM (`1.24 GB` free), `320.63 GB` free on data volume, `PREFLIGHT_RC=0`, and SHA-256 verified loading of `003`/`004`/`005`. Added `--require-ac`, live `GetSystemPowerStatus` telemetry, and `_WindowsKeepAwake` (`SetThreadExecutionState`) to `scripts/run_extended_pilot.py`. | **PASS** |
| **Phase 2 — 30-Minute Live Soak** | `1,800.85s` live `Wi-Fi` capture: `12,214` pkts (`0` drops), `2,114` flows emitted / `2,113` processed (`0` batch drops, `hwm=1`), peak WS `305.02 MB`, `Wi-Fi` `READY` at `360.4s` (`657` safe flows), `238` DB incidents (`979` occ), `PRAGMA quick_check: ok`. | **PASS** |
| **Phase 3 — 60-Minute Live Soak** | `3,601.97s` live `Wi-Fi` capture: `270,476` pkts (`0` collector drops), `9,312` flows emitted / `9,221` processed (`5` burst batch drops / `91` flows = `0.977%` at `1,772.72s`, `degraded_monitoring=True` latched across `62` intervals), peak WS `304.27 MB`, `Wi-Fi` `READY` at `360.46s` (`2,942` safe flows), `963` DB incidents (`3,307` occ), `PRAGMA quick_check: ok`. | **PASS** |
| **Phase 4 — Warmed-Baseline Comparison** | `883` identical live flows (`flow_stream_sha256` verified): `candidate_003` (`READY` at `#284`, `8/883 = 0.906%` `MALICIOUS`, `10.42%` review) vs `candidate_005` (`READY` at `#351`, `12/883 = 1.359%` `MALICIOUS`, `33.75%` review) vs `candidate_004` (`57/883 = 6.455%`). | **PASS** *(Findings govern Decision B)* |
| **Phase 5 — Failure Recovery** | Verified live NIC collector stop -> `CaptureState.ERROR` -> recovery (`+713` pkts), corrupt baseline & incident DB atomic backup/restore/restart, invalid bundle fallback, and M14/M15 automated tests. | **PASS** |
| **Phase 6 & 7 — Acceptance & Reports** | Evaluated all M14 hard gates and advisory items; delivered all 7 clean M15 reports under `audit/m15_final_pilot_qualification/`. | **PASS** |

---

## 3. Code Changes Implemented in M15

- **`scripts/run_extended_pilot.py`**: Added Win32 `get_power_status()` (`GetSystemPowerStatus`), `_WindowsKeepAwake` (`SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)` automatically released on exit), `--require-ac`, `--no-keep-awake`, per-checkpoint `power_status`, `power_preflight`, `power_postrun`, `ac_offline_intervals`, and `keep_awake_active`.
- **`tests/test_m15_final_pilot_qualification.py`**: Added `4` regression tests covering `--require-ac` battery gate, Win32 keep-awake cleanup on exception, warmed-baseline `WARMING_UP -> READY` parity & provenance separation, and end-to-end corrupt DB restore + queue overflow + SQLite write-error survival.

---

## 4. Final Verification Suite Results

| Check | Exact Command | Outcome | Exit Code |
| :--- | :--- | :--- | :---: |
| **M15 & M14 Focused Tests** | `.\.venv\Scripts\pytest.exe tests/test_m15_final_pilot_qualification.py tests/test_m14_long_duration_reliability.py -v` | **`8 passed in 9.73s`** | `0` |
| **Full Repository Test Suite** | `.\.venv\Scripts\pytest.exe -q` | **`183 passed, 1 warning in 119.73s (0:01:59)`** *(expected sklearn `IsolationForest` `max_samples` warning on 13-row fixture in `tests/test_m4_dataset_provisioning_and_training.py`)* | `0` |
| **Dependency Check** | `.\.venv\Scripts\python.exe -m pip check` | `No broken requirements found.` | `0` |
| **Import Verification** | `.\.venv\Scripts\python.exe -c "import agent, data_pipeline, detection, dashboard, training, scripts.start_netsentinel, scripts.manage_db, scripts.run_extended_pilot; print('IMPORTS_OK')"` | `IMPORTS_OK` | `0` |
| **Code & Doc Hygiene Scan** | `Select-String` across M15 script, tests & reports | `M15_HYGIENE_HITS=0` | `0` |

**Exact Resumable Operator Command (AC-Required 60-Minute Soak):**
```powershell
.\.venv\Scripts\python.exe scripts/run_extended_pilot.py --interface Wi-Fi --models-root <PATH_TO_MODELS_V2> --model-profile candidate_003_cse2018_l3 --duration-minutes 60 --sample-interval-sec 30 --require-ac --output-dir <OUTPUT_DIR>
```
