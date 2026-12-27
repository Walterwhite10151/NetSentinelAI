# NetSentinel AI 2.0 — M14 Long-Duration Reliability & Alert Precision Completion Report

**Branch:** `feature/martin-long-duration-reliability`  
**Base Branch & Commit:** `feature/martin-extended-pilot` (`e4bc8bb78d53d05ef98e8ea0cf61beabf783e397`)  
**Implementation Commit:** `7e92c34c477da02109eded85352b06a6490474c3`  
**Untouched Main Commit:** `7095b0f71714832cfb02b795c801f24abb4d3158`  
**Final Pilot Decision:** **B — Ready with restrictions**

---

## 1. Executive Summary

Milestone **M14** established controlled identical-stream precision benchmarks comparing **Candidate 003** vs. **Candidate 005** (alongside default **Candidate 004**) on real passive Windows `Wi-Fi` traffic, implemented bounded batch inference latency telemetry and defensive SQLite persistence exception isolation in `NetSentinelPipeline`, executed and verified recovery/reliability regression tests across crash/interruption/overflow/DB-corruption paths, defined explicit Hard-Failure vs. Advisory acceptance criteria, and documented hardware power constraints blocking unattended `30-min` / `60-min` soaks.

---

## 2. Phase-by-Phase Outcome Summary

| Phase | Outcome & Evidence | Status |
| :--- | :--- | :--- |
| **Phase 1 — Long-Duration Live Monitoring** | Added per-batch latency stats (`last`, `mean`, `p95`, `max` ms) to `detection/pipeline.py` & `scripts/run_extended_pilot.py`. Inspected power (`PowerOnline=False`, `Discharging=True`, **`31%`** battery, DC sleep `2,700s = 45m`). User explicitly approved documenting the AC blocker via `ask_question` rather than waiting for AC charge. Captured `180.44s` real `Wi-Fi` stream (`5,040` pkts, `0` drops, `223` flows); M13 `300.01s` (`24,122` pkts, `0` drops) remains longest sustained live soak. **`30-min` and `60-min` runs `BLOCKED` (not claimed).** | **PARTIALLY VERIFIED** *(30m & 60m **BLOCKED**)* |
| **Phase 2 — Controlled Model Comparison (`003` vs `005`)** | Replayed the exact identical `223`-flow genuine `Wi-Fi` stream through isolated pipelines: `candidate_003` yielded **`0` (`0.00%`) `MALICIOUS`** and `29` (`13.00%`) `UNCERTAIN_REVIEW`; `candidate_005` yielded **`1` (`0.45%`) `MALICIOUS`** and `54` (`24.22%`) `UNCERTAIN_REVIEW`; default `candidate_004` yielded **`7` (`3.14%`) `MALICIOUS`** and `50` (`22.42%`) `UNCERTAIN_REVIEW`. Root cause of `005` review inflation traced cleanly to DoS-retrained multiclass scores (`0.17–0.40 >= 0.15`) even when `rf_binary = 0.000`. | **VERIFIED** |
| **Phase 3 — Recovery & Reliability** | Discovered & fixed uncaught exception gap in `AlertDeduplicator.record()` (`detection/pipeline.py:162,182`) where an unexpected exception escaping `_store.upsert_incident` could crash `process_flows()`. Verified capture interruption -> `CaptureState.ERROR` -> recovery, dashboard restart, SQLite write-failure survival, atomic backup/restore over corrupt DBs, bounded queue overflow visibility (`recovered_since_overflow` + ack), and clean drain/shutdown. | **VERIFIED** |
| **Phase 4 — Acceptance Criteria** | Separated quantitative Hard Failure gates from Advisory Warnings in `PILOT_ACCEPTANCE_CRITERIA.md`. | **VERIFIED** |
| **Phase 5 & 6 — Reports, Tests & Delivery** | Delivered all 6 M14 reports (`0` hardcoded local paths) and executed full post-edit verification suite (`179 passed, 1 warning`). | **VERIFIED** |

---

## 3. Final Verification Suite Results (Post-Final-Code-Edit)

| Check | Exact Command | Outcome | Exit Code |
| :--- | :--- | :--- | :--- |
| M14 Focused Suite | `.\.venv\Scripts\pytest.exe tests/test_m14_long_duration_reliability.py -v` | **4 passed in 12.75s** | `0` |
| Full Repository Suite | `.\.venv\Scripts\pytest.exe -q` | **179 passed, 1 warning in 215.79s (0:03:35)** | `0` |
| Dependency Check | `.\.venv\Scripts\python.exe -m pip check` | `No broken requirements found.` | `0` |
| Import Check | `.\.venv\Scripts\python.exe -c "import agent, data_pipeline, detection, dashboard, training, scripts.start_netsentinel, scripts.manage_db, scripts.run_extended_pilot; print('IMPORTS_OK')"` | `IMPORTS_OK` | `0` |
| Code Hygiene Scan | `Select-String` across `detection/pipeline.py`, `scripts/run_extended_pilot.py`, `tests/test_m14_long_duration_reliability.py` | `M14_CODE_HYGIENE_HITS=0` | `0` |

Note: Single warning is sklearn's expected `IsolationForest` `max_samples` `UserWarning` on the 13-sample synthetic fixture in `tests/test_m4_dataset_provisioning_and_training.py`. Zero tests skipped or weakened.

---

## 4. Final Decision Justification: **B — Ready with restrictions**

NetSentinel AI 2.0 demonstrates reliable passive packet capture (`0` drops across `5,040` M14 and `24,122` M13 live packets), defensive failure isolation across NIC resets / queue overload / SQLite write errors / DB corruption, and clear operational superiority of **`candidate_005`** (`0.45%` benign `MALICIOUS`, faster `182.9 ms` batch latency) and **`candidate_003`** (`0.00%` benign `MALICIOUS`, `13.00%` review rate) over current default **`candidate_004`** (`3.14%` benign `MALICIOUS`) on real live `Wi-Fi` traffic.

It **cannot** be rated Decision `A` (`Expanded controlled pilot ready`) because **`30-minute` and `60-minute` live captures remain `BLOCKED`** on battery (`PowerOnline=False`, `31%`), default `candidate_004` exceeds the `< 1.0%` false `MALICIOUS` hard precision gate (operators must explicitly choose `005` or `003`), and dataset blockers (`PORT_SCAN`, unseen-host `Slowloris`) remain unresolved.
