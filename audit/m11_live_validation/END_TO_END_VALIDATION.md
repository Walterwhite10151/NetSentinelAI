# NETSENTINEL AI 2.0 — M11 END-TO-END VALIDATION REPORT

**Branch:** `feature/martin-live-system-validation`  
**Implementation Commit:** `9fa9b01e5295d01c11e191e72e08b3774aab3908`  
**Host OS & Runtime:** `Windows-11-10.0.26300-SP0`, Python `3.14.5`, Scapy `2.8.0`, Npcap (`STATE: 4 RUNNING`, `KERNEL_DRIVER`)  

---

## 1. Phase 1 — End-to-End Runtime Lifecycle & Architecture Diagram

The full local runtime lifecycle was audited across configuration, bundle loading, passive packet capture, flow aggregation, device attribution, baseline tracking, ML + OOD inference, session correlation, SQLite persistence, Streamlit presentation, and shutdown cleanup.

```mermaid
flowchart TD
    Startup["Application Startup (scripts/start_netsentinel.py or dashboard/app.py)"] --> Config["Configuration & Env Resolution (mode, interface, models_root, profile, SQLite DBs)"]
    Config --> ModelLoad["Model Discovery & Compatibility Validation (ModelManager + Schema v2.0.0 Hash Check)"]
    ModelLoad -->|Valid Bundle| ProfileReady["Active ML Profile (003 / 004 / 005)"]
    ModelLoad -->|Missing / Incompatible| Fallback["Baseline-Only Fallback + Explicit Dashboard Warning"]

    Config --> ModeBranch{"Monitoring Mode"}
    ModeBranch -->|DEMO| DemoSrc["Synthetic Demo Generator (Strict DEMO Isolation)"]
    ModeBranch -->|LIVE| CaptureInit["Passive Capture Initialization (NetworkCollector + PlatformAdapter / Npcap)"]

    CaptureInit -->|NIC Missing or Access Denied| CaptureErr["Capture State = ERROR (No Silent DEMO Fallback)"]
    CaptureInit -->|Active NIC| PktProc["Passive Packet Processing & L3 Byte Accounting"]
    PktProc --> FlowAgg["Flow & Window Aggregation (Bounded Queues)"]
    FlowAgg --> FeatEng["28-Feature Canonical Engineering (Strict L3 Parity)"]
    FeatEng --> DevId["4-Tier Honest Device Identity Attribution"]
    DevId --> Baseline["Per-Device Behavioural Baseline (LocalBaselineTracker + SQLite)"]
    Baseline --> Detect{"Detection Engine"}

    ProfileReady --> Detect
    Fallback --> Detect

    Detect --> MLInf["Supervised ML (RF/XGB Binary + Multiclass, FrozenEstimator-Safe SHAP)"]
    Detect --> OOD["Isolation Forest & OOD Analysis"]
    Detect --> SessCtx["Bounded Bidirectional SessionContextTracker"]

    MLInf --> Fusion["Decision Fusion (Model Policy Thresholds + Non-Auto-Attack Baseline Separation)"]
    OOD --> Fusion
    SessCtx --> Fusion

    Fusion --> Alerts["Explainable Alert Generation & Deduplication (AlertDeduplicator)"]
    Alerts --> Persist["SQLiteIncidentStore (WAL Mode, busy_timeout=5000, Corruption-Tolerant)"]
    FlowAgg -->|Queue Overflow| Degraded["Degraded-Monitoring Telemetry Exposure"]
    Persist -->|Write/Init Error| Degraded

    Persist --> Dash["DashboardDataService Snapshot -> 6 Streamlit Pages"]
    Degraded --> Dash
    Dash --> Shutdown["Graceful Shutdown (Stop Collector -> Drain Pipeline Queue -> Close SQLite Handles)"]
```

### Architecture Audit Findings & Fixes

| Check | Status | Audit Outcome |
| --- | --- | --- |
| Disconnected persistence path | **VERIFIED (Fixed)** | `AlertDeduplicator` previously retained alerts only in memory. Added `detection/alert_store.py` (`SQLiteIncidentStore`) and wired restart loading + `max_seq()` continuation + `move_to_end()` order restoration. |
| Calibrated model explainability mismatch | **VERIFIED (Fixed)** | `candidate_005_cse2018_l3_cal` uses scikit-learn `FrozenEstimator`, which broke `shap.TreeExplainer` during live Loopback capture. Added `_unwrap_estimator()` inside `detection/model_manager.py`. |
| Degraded state accuracy on shutdown | **VERIFIED (Fixed)** | `SQLiteIncidentStore.close()` previously could trip `persistence_degraded`. Added `_closed` guard and wired `deduplicator.close()` in both `NetSentinelPipeline.shutdown()` and `DashboardDataService.shutdown()`. |
| Passive-only invariant | **VERIFIED** | Zero active probing, ARP spoofing, or packet injection exists across `agent/network_collector.py`, `agent/platform_adapter.py`, or UI paths. |

---

## 2. Phase 2 — Genuine Live Passive Capture Validation

Live capture was executed independently from PCAP replay using both native host privileges (`BypassSandbox: true`) and restricted sandbox privileges (`BypassSandbox: false`) on Windows 11.

| Scenario | Environment | Observed State / Telemetry | Status |
| --- | --- | --- | --- |
| Interface discovery | Native Windows 11 (`BypassSandbox: true`) | Enumerated 9 NICs (`Ethernet`, `Local Area Connection* 3/4/10/11/12`, `Ethernet 2`, `Wi-Fi` `10.161.57.71` / `a8:93:4a:0d:1a:9b`, `Loopback Pseudo-Interface 1`). | **VERIFIED** |
| Live `Wi-Fi` capture (`candidate_004_cse2018_l3_dos`) | Native Windows 11 via `DashboardDataService` | `initial_capture_state="running"`, `mid_capture_state="running"`, `post_stop_capture_state="stopped"`, `capture_error=None`, `packets_captured=798–932`, `packets_processed=798–932`, `packets_dropped=0`, `flows_emitted=9`, `flows_processed_pipeline=9`, `bundle_version="2.0.0-cse2018-l3-dos-004"`, `active_devices=1`. Standalone `NetworkCollector('Wi-Fi')` also captured `980 packets / 14 flows`. | **VERIFIED** |
| Live `Loopback Pseudo-Interface 1` capture (`candidate_005_cse2018_l3_cal`) | Native Windows 11 + `flagged_only` SHAP | `capture_state="stopped"`, `packets_captured=187`, `flows_emitted=25`, `flows_processed_pipeline=25`, `bundle_version="2.0.0-cse2018-l3-cal-005"`, zero runtime errors after `FrozenEstimator` unwrap fix. | **VERIFIED** |
| Unavailable NIC (`NonExistentNIC_999`) | Native Windows 11 (`DashboardDataService` LIVE) | `mode="LIVE"`, `capture_state="error"`, `no_demo_fallback=True`; error message explicitly listed all 9 valid Windows NIC names. | **VERIFIED** |
| Insufficient Npcap permissions | Restricted Sandbox (`BypassSandbox: false`) | `Loopback Pseudo-Interface 1` capture raised `OSError: \Device\NPF_Loopback: You don't have permission to perform this capture on that device (The helper program for "Admin-only Mode" must be allowed to make changes to your device)`; `NetworkCollector('Wi-Fi')` raised `InterfaceNotFoundError`; pipeline surfaced `error` state without crashing or falling back to DEMO. | **VERIFIED** |

---

## 3. Phase 3 — Explicit Model Profile Selection Validation

`DashboardDataService.list_available_model_profiles()`, `set_model_profile()`, `set_models_root()`, and `ModelManager.inspect_bundle_manifest()` were verified against `D:\NetSentinelDatasets\models\v2`:

| Selection | Loaded Bundle Version | Policy / Thresholds | Schema Compatibility | Status |
| --- | --- | --- | --- | --- |
| `auto` | Best discovered bundle | Per-manifest policy | Verified SHA/version `2.0.0` | **VERIFIED** |
| `baseline-only` | None (`ml_available=False`) | Baseline + OOD only | Explicit baseline-only mode | **VERIFIED** |
| `candidate_003_cse2018_l3` | `2.0.0-cse2018-l3-003` | `2.0.0-val-optimized` (`atk=0.30`) | Exact L3 28-feature parity | **VERIFIED** |
| `candidate_004_cse2018_l3_dos` | `2.0.0-cse2018-l3-dos-004` | `2.0.0-val-optimized` (`atk=0.22`) | Exact L3 28-feature parity | **VERIFIED** |
| `candidate_005_cse2018_l3_cal` | `2.0.0-cse2018-l3-cal-005` | `2.0.0-m10-cal-val-governed` (`atk=0.35`) | Exact L3 28-feature parity | **VERIFIED** |
| `nonexistent_bundle_xyz` | `unavailable-baseline-only` | Safe degraded/fallback status | Explicit error surfaced | **VERIFIED** |

---

## 4. Phase 4 — SQLite Persistence & Fault Resilience Validation

Separate from live-NIC traffic capture, persistence lifecycle tests used real PCAP replay (`Thursday-22-02-2018_UCAP172.31.69.28.pcap`, `3,556` flows) and fault injection:

- **Restart Continuity:** Re-opening the same SQLite incident DB after pipeline shutdown retained `45 == 45` incidents with `exact_order_match: True` (top incident `inc-56523a25ed`, `direct_ml`), alongside `baseline_devices_retained=4`, `bundle_version_survived=True`, `baseline_db_bytes=151552`, `incident_db_bytes=512000` in the pre-shutdown audit run.
- **Corrupted Database Fault Injection (`corrupt_incidents.db`):** Passing an invalid non-SQLite byte file to `SQLiteIncidentStore` yielded `pipeline_survived_without_crash=True`, `degraded_monitoring_triggered=True`, `persistence_errors=1`, and `degraded_reasons=["Incident SQLite persistence error: Incident DB init failed (...): file is not a database."]`.
- **Clean Shutdown Verification:** `SQLiteIncidentStore.close()` cleanly releases file locks on Windows and marks `_closed=True` so `persistence_degraded` stays `False`.

---

## 5. Phase 5 — Dashboard End-to-End Validation

| Validation Method | Coverage | Outcome | Status |
| --- | --- | --- | --- |
| Programmatic Streamlit `AppTest` (`tests/test_m11_live_integration.py`) | All 6 pages (`Overview`, `Live Network Monitor`, `Device Behaviour`, `Threat Detection`, `Incident History`, `Model Insights`) in both `DEMO` and `LIVE` modes | Verified rendering, explicit model profile selectors, capture states, and honest device identity labels as part of `pytest -q` (`166 passed`). | **VERIFIED** |
| Interactive Live Browser Run (`http://localhost:8511`) | Manual/subagent UI walkthrough in Chromium | Streamlit started cleanly and opened initial views, then the run received `[BROWSER_USER_TAKEOVER]` during `Device Behaviour` navigation. Subagent stopped immediately and daemon `task-1751` was cleanly killed. No screenshots were finalized. | **NOT VERIFIED** |

---

## 6. Phase 6 — Sustained, Burst & Shutdown Resource Validation

Measured using genuine PCAP replay (`Thursday-22-02-2018_UCAP172.31.69.28.pcap`, `3,556` flows) on Windows 11:

| Run Profile | Batches Submitted / Processed | Dropped Batches / Flows | Peak Queue HWM | CPU / Wall / Shutdown Timing | Memory Working Set | Degraded State | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Sustained (`block=True`) | `28` / `28` | `0` / `0` | `27 / 32` | Bounded synchronous drain | Within baseline bounds | `degraded_monitoring=False`, `stored_incidents=45` | **VERIFIED** |
| Burst (`block=False`) + `shutdown()` | Burst stress until queue saturation | `24` overflow batches / `1,508` dropped flows | `32 / 32` | `wall_sec=30.657`, `cpu_sec=29.266` (`95.46%` single-core), `shutdown_ms=12772.53` | Start `349.45 MB` -> End `413.01 MB` (Peak `485.06 MB`) | Overflow surfaced in telemetry; `pending_batches=0`, `persistence_degraded=False`, `closed=True`, `baseline_db_bytes=180224`, `incident_db_bytes=421888` | **VERIFIED** |
