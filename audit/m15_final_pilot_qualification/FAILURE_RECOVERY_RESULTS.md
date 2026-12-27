# NetSentinel AI 2.0 — M15 Failure Recovery & Resilience Results

**Status:** **`PASS`** across live Wi-Fi capture interruption, corrupt SQLite restore, missing-model fallback, bounded queue overload (`t=1,772.72s` during 60m live soak + deterministic stress), and clean worker shutdown.

---

## 1. Live Hardware & Real-Bundle Recovery Probe (`Wi-Fi` + `candidate_003`)

| Failure Scenario Tested | Measured Behaviour | Evidence / Numbers | Status |
| :--- | :--- | :--- | :--- |
| **Unexpected Mid-Run Collector Stop** | `_capture_loop` detected stopped live collector automatically, switched `CaptureState -> ERROR` (`mode` preserved `LIVE`, **never** entered `DEMO`), surfaced explicit error text. | `packets_before_error = 1,264`, `capture_state = "error"`, `capture_error = "Collector stopped unexpectedly."` | **PASS** |
| **Capture Restart After Error** | `svc.start_live_capture("Wi-Fi")` re-initialized passive collector cleanly and resumed streaming without restarting Python process. | `capture_state = "running"`, `capture_error = None`, `packets_after_recovery = 1,977` (`+713` new live packets) | **PASS** |
| **Corrupt Live SQLite DBs + Restart** | External overwrite of BOTH live `baseline.db` and `incidents.db` repaired cleanly from online backups (`SQLiteIncidentStore.restore_database` + SQLite online `backup()`), restarted cleanly. | `incident_restore_ok = True`, `baseline_quick_check = True`, `incident_quick_check = True`, `reloaded_incidents = 5 / 5`, `reloaded_devices = ["mac:a8:93:4a:0d:1a:9b", "Wi-Fi"]` | **PASS** |
| **Invalid / Corrupt Model Profile** | Explicitly requested invalid bundle degraded safely to `baseline-only` mode with visible load error, `mode=LIVE`, `0` crashes. | `ml_available = False`, explicit `Missing manifest.json` surfaced | **PASS** |
| **Graceful Shutdown & Worker Drain** | Clean shutdown stopped capture & pipeline threads with zero orphan background workers. | `shutdown_ms = 164.7 ms`, `threads_after_shutdown = ["MainThread"]` | **PASS** |

---

## 2. Organic Queue Overload & Recovery Verified in 60-Minute Live Soak

During the live 60-minute `Wi-Fi` run:
- At `t = 1,772.72s`, real burst load (`+15,144` packets / `+488` flows in `30s`) saturated the `32`-slot bounded pipeline queue (`queue_high_water_mark = 32`), dropping `5` batches / `91` flows (`0.977%` of `9,312` emitted flows).
- Pipeline **never stalled, crashed, or dropped silently**: `degraded_monitoring` flipped to `True` immediately and stayed visibly latched across all `62` subsequent checkpoints (`30.5 minutes`).
- Over the remaining `1,827s` (`+186,306` more packets, `+6,049` more flows), `0` additional batches dropped (`0` processing errors), confirming sustained throughput recovery before clean `27.41 ms` shutdown (`["MainThread"]`).

---

## 3. Automated Failure-Injection Regression Tests (`tests/test_m15_final_pilot_qualification.py` & `test_m14_long_duration_reliability.py`)

- **AC Power Gate (`test_m15_require_ac_blocks_when_battery_offline`):** Verifies `--require-ac` aborts immediately before capture/preflight initialization when `ac_online=False`.
- **Sleep Prevention Cleanup (`test_m15_windows_keep_awake_sets_and_restores_execution_state`):** Verifies Win32 `SetThreadExecutionState(0x80000001)` sets active monitoring keep-awake state and restores `0x80000000` inside `finally:` even on unhandled exceptions.
- **SQLite Write-Error Isolation (`test_m15_failure_recovery_baseline_persistence_and_no_silent_loss` + `test_m14_sqlite_write_failure_survival_and_incident_recovery`):** Simulating mid-run `sqlite3.OperationalError` during `upsert_incident()` keeps the capture/detection pipeline alive, flags `persistence_degraded=True` and `degraded_monitoring=True`, and preserves valid previous DB snapshots via atomic backup/restore.
- **Overflow Acknowledgment Discipline (`test_m15_*` + `test_m14_queue_overflow_*`):** Verifies `acknowledge_degraded_state()` refuses to clear `degraded_monitoring` while overload is active, permits clearing only after queue drain, and permanently preserves cumulative `batches_dropped_queue_full` and `flows_dropped_queue_full`.
