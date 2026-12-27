# NetSentinel AI 2.0 — M12 Controlled Local Pilot Completion Report

**Project Owner:** Martin  
**Milestone:** M12 — Controlled Local Pilot and Product Readiness  
**Branch:** `feature/martin-controlled-local-pilot`  
**Base Branch & Commit:** `feature/martin-live-system-validation` (`5a516d5d93649d4ebed6800c577e131e1a265bee`)  
**Implementation Commit:** `12ff052b66222c015eaecc024c0c5815a2199a40`  
**Untouched Main Commit:** `7095b0f71714832cfb02b795c801f24abb4d3158`  
**Pilot Readiness Decision:** **B. Ready with restrictions (Approved for Controlled Local Windows 11 Pilot Only)**

---

## 1. Executive Summary

Milestone M12 transitioned **NetSentinel AI 2.0** from a tested research prototype into a hardened, operator-ready local passive monitoring application with deterministic Windows-first preflight validation, non-destructive SQLite lifecycle management, improved incident investigation workflows, measured sustained-live resource telemetry, and an honest operational readiness assessment.

All M1–M11 passive capture, canonical 28-feature L3 engineering, device identity non-conflation, anti-poisoning baseline isolation, session-context correlation, supervised ML + Isolation Forest/OOD fusion, and explicit model-profile switching (`candidate_003`, `candidate_004`, `candidate_005`, or `baseline-only`) were preserved intact.

**Overall Outcome:** Recommended Decision **B (Ready with restrictions)** for controlled single-host / local-segment Windows 11 monitoring under Npcap, with explicit documentation of sustained soak gaps (`30-min` / `1-hr` runs `NOT RUN`), unvalidated classes (`PORT_SCAN`), uncalibrated `candidate_004` `rf_binary` caveat, and cold-start baseline warm-up expectations.

---

## 2. Phase-by-Phase Implementation & Verification Summary

| Phase | Scope | Classification | Primary Evidence |
| :--- | :--- | :--- | :--- |
| **Phase 1 — One-Command Startup** | Hardened `scripts/start_netsentinel.py` with Python `>=3.11` & `shap` checks, interface discovery, model validation (`003`/`004`/`005`/`baseline-only`), `--probe-privileges` (via `ScapyCaptureBackend`), SQLite `PRAGMA quick_check`, port check (`check_port_available`), graceful child signal handling, zero hardcoded paths, and strict refusal to fall back to DEMO when LIVE fails. | **VERIFIED** | `scripts/start_netsentinel.py`, `tests/test_m12_controlled_pilot.py::test_m12_preflight_*`, live CLI probe runs (`Wi-Fi` rc=`0`, `InvalidNIC_M12` rc=`1`). |
| **Phase 2 — Long-Running Monitoring** | Executed `180.35s` (`196.34s` wall) genuine passive `Wi-Fi` capture with checkpoints every `30s`, zero drops, clean `10.53 ms` shutdown, plus separate `3,556`-flow PCAP replay stress test (`252.97 flows/sec`). Continuous `30-min` and `1-hr` live runs remain `NOT RUN`. | **PARTIALLY VERIFIED** | `PILOT_ACCEPTANCE_MATRIX.md`, `RESOURCE_BUDGET.md`, staged live telemetry run. |
| **Phase 3 — Multi-Device Behavioural Monitoring** | Validated per-device baseline isolation (`dev-alpha` vs `dev-beta` vs `mac_only`), strict MAC non-verification (`MAC-derived` never counted as verified), anti-poisoning (`update_batch_if_safe` rejects anomalous/malicious flows), cold-start `WARMING_UP` -> `READY` (`249/200` samples on `Wi-Fi`), and full SQLite baseline recovery across restart. | **VERIFIED** | `detection/local_baseline.py`, `tests/test_m12_controlled_pilot.py::test_m12_multi_device_*`, live browser screenshot `m12_device_behaviour.png`. |
| **Phase 4 — Alert & Incident Investigation** | Extended `filter_incidents()` with `verdict` and `detection_origin` filtering plus richer search haystacks; upgraded `dashboard/pages/incident_history.py` with Verdict/Origin filters, Verdict/Origin/Model table columns, plain-language `Incident Investigation Summary` (`What happened`, `Device & Trust`, `Triggered Gates`, `Why Flagged`, `Top Contributing Features`), and `Incident Persistence & Retention Health` expander. | **VERIFIED** | `dashboard/service.py`, `dashboard/pages/incident_history.py`, `tests/test_m12_controlled_pilot.py::test_m12_incident_investigation_*`, live browser screenshot `m12_incident_history.png`. |
| **Phase 5 — SQLite Lifecycle & Retention** | Enhanced `SQLiteIncidentStore` (`detection/alert_store.py`) and `LocalBaselineTracker` (`detection/local_baseline.py`) with append-only JSONL archive-before-evict (`_archive_rows_locked`), opt-in age archival (`archive_incidents(dry_run=True)`), `backup_database()`, staging-verified `restore_database()` (atomic `os.replace` + stale WAL/SHM cleanup), `verify_integrity()`, `get_db_metrics()`, and `scripts/manage_db.py`. Fixed `pipeline.py` & `service.py` env/arg wiring. | **VERIFIED** | `detection/alert_store.py`, `detection/pipeline.py`, `scripts/manage_db.py`, `tests/test_m12_controlled_pilot.py::test_m12_sqlite_*`, PCAP overflow archival (`25` active, `14` JSONL archived). |
| **Phase 6 — Resource & Performance Budget** | Measured idle (`196.78 MB` WS), per-bundle model memory (`+27.34` to `+39.01 MB` WS), `180.35s` live `Wi-Fi` footprint (`259.54 MB` final / `284.56 MB` peak WS), PCAP throughput (`252.97 flows/sec`, `p50=451.11 ms`, `p95=606.25 ms`, `p99=642.15 ms`), SQLite WAL/query sizes (`0.114–0.343 ms`), and bounded shutdown (`10.53 ms`, `1` thread). | **VERIFIED** | `RESOURCE_BUDGET.md`. |
| **Phase 7 — UX & Live Browser Walkthrough** | Verified live Streamlit dashboard Pages 1–5 (`Overview`, `Live Network Monitor`, `Device Behaviour`, `Threat Detection`, `Incident History`) interactively under genuine `Wi-Fi` LIVE capture (`hasTraceback: false`, distinct LIVE badges, 0 silent fallbacks). Page 6 (`Model Insights` -> `candidate_005` switch) hit `BROWSER_HARNESS_OP_TIMEOUT` (`BLOCKED` in M12 harness; previously verified in M11 + M11/M12 `AppTest`). | **PARTIALLY VERIFIED** | M12 browser screenshots (`m12_overview.png` through `m12_incident_history.png`), `tests/test_m11_live_integration.py`, `tests/test_m12_controlled_pilot.py`. |

---

## 3. Code & Bug Fixes Delivered in M12

1. **`detection/alert_store.py`:**
   - Added indexes `idx_incident_history_last_seen` and `idx_incident_history_id`.
   - Implemented `_archive_rows_locked()` to append full evicted/aged incident records (`incident_id`, `incident_key`, timestamps, counts, evidence) to date-partitioned JSONL before deleting from SQLite, refusing silent deletion when archival is disabled unless `allow_unarchived_prune=True`.
   - Implemented `archive_incidents(..., dry_run=True)`, online `backup_database()`, static `restore_database()` (restores to staging file, validates `PRAGMA quick_check`, clears stale `-wal`/`-shm`, atomically replaces target), `verify_integrity()`, and `get_db_metrics()`.
2. **`detection/local_baseline.py`:**
   - Added non-invasive `verify_integrity()`, `backup_database()`, and `get_db_metrics()` without altering mathematical baseline updates or anti-poisoning behavior.
3. **`detection/pipeline.py` & `dashboard/service.py`:**
   - Plumbed `incident_archive_dir`, `incident_retention_days`, `auto_archive_on_overflow`, and `max_incidents` (and env vars `NETSENTINEL_INCIDENT_ARCHIVE_DIR`, `NETSENTINEL_RETENTION_DAYS`, `NETSENTINEL_MAX_INCIDENTS`) into `AlertDeduplicator`, `NetSentinelPipeline`, and `DashboardDataService`.
   - Extended `filter_incidents()` with `verdict`, `detection_origin`, and expanded free-text search.
4. **`dashboard/pages/incident_history.py`:**
   - Fixed SHAP attribute access bug discovered during `AppTest` verification (`c.feature_name` and `c.shap_value` on `FeatureContribution`, rather than `.feature`/`.contribution`).
   - Added Verdict/Origin filters, Verdict/Origin/Model columns, `_origin_badge_html()`, structured `Incident Investigation Summary`, and `Incident Persistence & Retention Health` expander.
5. **`scripts/start_netsentinel.py` & `scripts/manage_db.py`:**
   - Added port availability check (`check_port_available`), existing DB `PRAGMA quick_check`, passive Scapy privilege probe (`_probe_capture_privilege`), explicit `--archive-dir`/`--retention-days`/`--max-incidents`/`--probe-privileges` options, clean child shutdown, and offline SQLite maintenance CLI (`status`, `verify`, `backup`, `restore`, dry-run/opt-in `archive`).

---

## 4. Model Bundle Compatibility Check (`models/v2`)

All three candidate bundles passed `ModelManager.inspect_bundle_manifest()` after the final M12 code changes (`compatible=True`, `error=None`, `schema_version=2.0.0`, `byte_semantics=l3_ip_total`):

| Profile Folder | Bundle Version | Policy Thresholds (`attack` / `multi` / `review`) | Calibration Status | Load Time / +WS RAM |
| :--- | :--- | :--- | :--- | :--- |
| `candidate_003_cse2018_l3` | `2.0.0-cse2018-l3-003` | `0.30` / `0.36` / `0.15` | 4/4 supervised calibrated (`isotonic` / `sigmoid`) | `935.70 ms` / `+39.01 MB` |
| `candidate_004_cse2018_l3_dos` *(default)* | `2.0.0-cse2018-l3-dos-004` | `0.22` / `0.26` / `0.15` | `rf_binary`: `uncalibrated_fallback`; 3/4 calibrated | `678.21 ms` / `+30.27 MB` |
| `candidate_005_cse2018_l3_cal` | `2.0.0-cse2018-l3-cal-005` | `0.35` / `0.39` / `0.15` | 4/4 supervised calibrated (`rf_prefit_isotonic` + `isotonic`) | `682.27 ms` / `+27.34 MB` |

Note: Default model selection was intentionally preserved (`candidate_004_cse2018_l3_dos`), and operators can switch explicitly via `--model-profile` or `NETSENTINEL_MODEL_PROFILE`.

---

## 5. Final Verification Suite Results (Post-Final-Edit)

| Check | Exact Command | Result | Exit Code |
| :--- | :--- | :--- | :--- |
| M12 Focused Tests | `.\.venv\Scripts\pytest.exe tests/test_m12_controlled_pilot.py -v` | **4 passed in 32.84s** | `0` |
| Full Repository Test Suite | `.\.venv\Scripts\pytest.exe -q` | **171 passed, 1 warning in 251.45s (0:04:11)** | `0` |
| Dependency Consistency | `.\.venv\Scripts\python.exe -m pip check` | `No broken requirements found.` | `0` |
| Module Import Verification | `.\.venv\Scripts\python.exe -c "import agent, data_pipeline, detection, dashboard, training, scripts.start_netsentinel, scripts.manage_db; print('IMPORTS_OK')"` | `IMPORTS_OK` | `0` |
| Bundle Compatibility Check | `ModelManager.inspect_bundle_manifest()` across `models/v2` | 3/3 `compatible=True`, `error=None` | `0` |
| Port & Orphan Check | `Get-NetTCPConnection -LocalPort 8511` & process scan | `PORT_8511_OPEN=False`, `ORPHAN_NETSENTINEL_PROCS=0` | `0` |
| Code Hygiene Scan | `Select-String` across all 8 M12 code/test files | `HYGIENE_HITS=0` (0 hardcoded local paths or secrets) | `0` |

Note on 1 pytest warning: `tests/test_m4_dataset_provisioning_and_training.py::test_labeled_multi_pcap_to_candidate003_pipeline_to_alerts_end_to_end` emitted sklearn's expected `UserWarning` when small synthetic test fixture `n_samples=13 < max_samples=4096` for `IsolationForest`. Zero test failures or skipped assertions occurred across all 171 tests.

---

## 6. Readiness Decision & Conditions

**Decision: B — Ready with restrictions.**

NetSentinel AI 2.0 is ready for a **controlled local pilot on Windows 11 with Npcap installed**, subject to the operational boundaries documented in [`OPERATIONS_GUIDE.md`](OPERATIONS_GUIDE.md), [`RESOURCE_BUDGET.md`](RESOURCE_BUDGET.md), and [`KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md):
1. Do not claim 30-minute or 1-hour soak stability until executed directly in the pilot window (`NOT RUN` in M12).
2. Treat `MAC-derived` device identities as unstable/unverified link-layer observations rather than verified hardware ownership.
3. Expect `200` safe `NORMAL` warm-up flows per device scope before per-device baseline deviation stabilizes.
4. Select `candidate_005_cse2018_l3_cal` via `--model-profile` when well-calibrated binary confidence (`attack_threshold=0.35`, all 4 slots calibrated) is preferred over `candidate_004`'s higher DoS sensitivity / higher false-positive trade-off.
5. Monitor SQLite DB/WAL size and configure `--archive-dir` and `scripts/manage_db.py` rather than running unbounded long-term storage.
