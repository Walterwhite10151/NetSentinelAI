# NetSentinel AI 2.0 — M13 Extended Pilot & Detection Generalization Completion Report

**Branch:** `feature/martin-extended-pilot`  
**Base Branch & Commit:** `feature/martin-controlled-local-pilot` (`d76cb969952252e674fae1a0645d7acb452003ff`)  
**Untouched Main Commit:** `7095b0f71714832cfb02b795c801f24abb4d3158`  
**Final Readiness Decision:** **B — Ready with existing restrictions**

---

## 1. Executive Summary

Milestone **M13** audited and tested sustained passive Windows `Wi-Fi` monitoring, multi-device baseline isolation and identity instability, real-world live alert cluster quality, `Model Insights` UI responsiveness and live Chrome verification across Candidates `003`, `004`, and `005`, and independent `PORT_SCAN` / `Slowloris` dataset availability.

All existing M1–M12 architecture, default bundle (`candidate_004_cse2018_l3_dos`), and passive-only safeguards were preserved intact.

---

## 2. Phase-by-Phase Status Classification

| Phase | Outcome | Classification | Key Evidence & Notes |
| :--- | :--- | :--- | :--- |
| **Phase 1 — Extended Live Monitoring** | Executed a genuine `300.01s` (`5-minute`) Windows `Wi-Fi` capture via `scripts/run_extended_pilot.py` (`24,122` packets, `0` drops, `305` flows, `13.31 ms` shutdown, `48` incidents + `2` scopes persisted across restart). Delivered standalone AC-ready runner for `30m`/`60m` sessions. Both continuous `30-minute` (`1800s`) and `60-minute` (`3600s`) live runs could not execute under `45% -> 38%` discharging battery and interactive turn window limits. | **PARTIALLY VERIFIED** *(30m & 60m **BLOCKED**)* | [`LONG_DURATION_MONITORING.md`](LONG_DURATION_MONITORING.md), `scripts/run_extended_pilot.py` |
| **Phase 2 — Multi-Device Generalization** | Verified real multi-scope separation (`Wi-Fi`, `mac:a8:93:4a:0d:1a:9b`, `mac:9e:86:49:a8:56:14`), reconnection across timestamps, MAC non-promotion, plus deterministic tests (`test_m13_multi_device_isolation_warmup_and_persistence`, `test_m13_device_reconnection_and_identity_instability`) covering isolation, warm-up (`0..200`), anti-poisoning, DHCP IP rebind, ambiguity guard, and traffic shifts. | **VERIFIED** | [`MULTI_DEVICE_VALIDATION.md`](MULTI_DEVICE_VALIDATION.md), `tests/test_m13_extended_pilot.py` |
| **Phase 3 — Alert Quality Investigation** | Inspected persisted M12 live browser DB (`121` incidents; `81` `UNCERTAIN_REVIEW`), M12 `180s` run summary (`22` `UNCERTAIN_REVIEW`), and M13 `300s` captured DB (`48` incidents; `36` `UNCERTAIN_REVIEW`). Documented every cluster by detection origin, SHAP features, device scope, confidence, baseline, session context, and normal-traffic explainability without downgrading or suppressing legitimate alerts (including genuine link-local `fe80::` 15-port discovery probes). | **VERIFIED** | [`ALERT_QUALITY_ANALYSIS.md`](ALERT_QUALITY_ANALYSIS.md) |
| **Phase 4 — Model Insights UI (`003` / `004` / `005`)** | Diagnosed prior timeout (`73,136 B` `dataset_provenance` open DOM tree + reload sync + `EVAL_ISOLATED_TIMEOUT` / `USER_TAKEOVER`), optimized `dashboard/pages/model_insights.py` (compact tables + collapsed expanders + >4 KB trimming), fixed `detection/model_manager.py` clearing stale `uncalibrated_slots`, and verified **all 3** candidates in BOTH `AppTest` AND live Chrome (`http://localhost:8512`, `hasTraceback: false`). | **VERIFIED** | `dashboard/pages/model_insights.py`, `detection/model_manager.py`, `tests/test_m13_extended_pilot.py`, staged Chrome screenshots `m13_candidate_{004,005,003}.png` |
| **Phase 5 — Detection Generalization (`PORT_SCAN` & `Slowloris`)** | Re-checked UNB CIC-IDS2017 (`cicresearch.ca` DNS resolution failed: `gaierror [Errno 11001]`) and S3 CSE-CIC-IDS2018 inventory (`Thursday-15-02-2018` Slowloris targets only `172.31.69.25` from `18.217.165.70`; CSVs omit IP/port columns; no `PORT_SCAN` attack scenario exists in CSE-CIC-IDS2018). Preserved limitations without fabricating labels. | **BLOCKED** *(Missing legitimate datasets)* | [`KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md) |
| **Phase 6 — Verification Suite & Delivery** | Full repository test suite, M13 tests, `pip check`, standalone imports, and hygiene checks executed cleanly after final code edits. | **VERIFIED** | Command table below |

---

## 3. Verification Results (Post-Final-Code-Edit)

| Check | Command | Outcome | Exit Code |
| :--- | :--- | :--- | :--- |
| M13 Regression Suite | `.\.venv\Scripts\pytest.exe tests/test_m13_extended_pilot.py -v` | **4 passed in 16.85s** (`test_m13_extended_pilot.py`) | `0` |
| Full Repository Suite | `.\.venv\Scripts\pytest.exe -q` | **175 passed, 1 warning in 209.92s (0:03:29)** | `0` |
| Dependency Check | `.\.venv\Scripts\python.exe -m pip check` | `No broken requirements found.` | `0` |
| Import Verification | `.\.venv\Scripts\python.exe -c "import agent, data_pipeline, detection, dashboard, training, scripts.start_netsentinel, scripts.manage_db, scripts.run_extended_pilot; print('IMPORTS_OK')"` | `IMPORTS_OK` | `0` |
| Candidate `AppTest` (`003`/`004`/`005`) | Explicit `AppTest` sweep across `Model Insights` | `004` (`0.22`), `005` (`0.35`, 4/4 cal), `003` (`0.30`, 4/4 cal) `ok: true`, `df_count: 3` | `0` |
| Live Chrome (`004` / `005` / `003`) | Browser verification on `http://localhost:8512` (`PORT_8512_OPEN=False` post-stop) | `hasTraceback: false` across all 3 candidates (`004`, `005`, `003`); staged screenshots captured | — |
| Code Hygiene Scan | `Select-String` across all 4 M13 code/test files | `M13_CODE_HYGIENE_HITS=0` | `0` |

Note: The single pytest warning is the existing sklearn `IsolationForest` `max_samples` `UserWarning` on the 13-sample synthetic fixture in `tests/test_m4_dataset_provisioning_and_training.py`. Zero skipped tests or failures occurred.

---

## 4. Model Insights Timeout Root Cause & Fix Summary

1. **Prior M12 Failure (`27fa0f6d`):** Candidate `005` embeds a `73,136`-byte `dataset_provenance` block inside `manifest.json` (`calibration_results`: `30,355 B` + `trained_metadata`: `41,219 B`, duplicating calibration results twice). Rendering that tree eagerly via `st.json(ev.training_provenance)` inflated React DOM rendering during model reload.
2. **Initial M13 Attempt Failure (`a0286a4c`):** Inspecting `transcript.jsonl` showed `Model Insights & Provenance` actually rendered on `candidate_004`, but `waitFor(getByText("2.0.0-cse2018-l3-dos-004").first())` timed out (`EVAL_ISOLATED_TIMEOUT` after 29s) due to matching offscreen sidebar text, followed by `USER_TAKEOVER` (`08:38:28Z`) and user cancellation.
3. **Code Fixes Implemented:**
   - `dashboard/pages/model_insights.py`: Added fast summary `DataFrame` tables for `Calibration Status` and `Training Provenance`, moved verbose raw JSON payloads into collapsed `st.expander(..., expanded=False)`, and omitted >4 KB nested trial/bin arrays from raw DOM JSON rendering.
   - `detection/model_manager.py`: Cleared inherited legacy `"uncalibrated_slots"` key from `training_provenance` whenever all 4 runtime supervised estimators are calibrated (`all_supervised_calibrated == True`), discovered during the Chrome visual pass on `candidate_005`.
4. **Live Retry Verification (`b6e82af2` + `AppTest`):** Verified `candidate_004`, `candidate_005`, and `candidate_003` cleanly in both `AppTest` and live Chrome (`1440x900`, `hasTraceback: false`).

---

## 5. Pilot Readiness Decision

**Decision: B — Ready with existing restrictions.**

- **What is Proven:** Passive Windows `Wi-Fi` capture is stable over `300.01s` (`24,122` packets, `0` drops, `13.31 ms` shutdown), SQLite lifecycle & restart persistence operate reliably, `Model Insights` now renders all three candidates cleanly in live Chrome and `AppTest`, multi-device baseline isolation/reconnection/anti-poisoning pass comprehensive verification, and live `UNCERTAIN_REVIEW` behavior is forensically understood.
- **Why Not Decision A (`Expanded controlled pilot`):** Continuous `30-minute` and `60-minute` soak runs remain `BLOCKED` by host battery constraints (`45% -> 38%` discharging) and session window limits; real `PORT_SCAN` and unseen-victim `Slowloris` validation remain `BLOCKED` due to missing legitimate datasets; `candidate_004` still generates elevated false positives (`5` false `MALICIOUS` & bursty TLS `UNCERTAIN_REVIEW` in `300s`) unless operators explicitly switch to `candidate_005` (`attack_threshold=0.35`, 4/4 calibrated).
