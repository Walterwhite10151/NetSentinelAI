# NETSENTINEL AI 2.0 — M11 END-TO-END VALIDATION REPORT

**Branch:** `feature/martin-live-system-validation`  
**Implementation Commits:** `9fa9b01e5295d01c11e191e72e08b3774aab3908`, `83ce9f82031ff47e3c5d8a2a90c47c8c1c979d73`  
**Host OS & Runtime:** `Windows-11-10.0.26300-SP0`, Python `3.14.5`, Scapy `2.8.0`, Npcap (`KERNEL_DRIVER` `RUNNING`)  

---

## 1. End-to-End Runtime Architecture Diagram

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

    Persist --> Dash["DashboardDataService Snapshot -> 6 Streamlit Pages (Paginated Threat Detection UI)"]
    Degraded --> Dash
    Dash --> Shutdown["Graceful Shutdown (Stop Collector -> Drain Pipeline Queue -> Close SQLite Handles)"]
```

---

## 2. Genuine Live Passive Capture Validation (Strictly Separate from PCAP Replay)

| Test Run | Environment | Observed Telemetry | Status |
| --- | --- | --- | --- |
| Live `Wi-Fi` Isolated Probe (`task-1984`, `candidate_004_cse2018_l3_dos`) | Native Windows 11 (`BypassSandbox: true`, `DashboardDataService`) | `interfaces_discovered=9`, `initial_capture_state="running"`, `mid_capture_state="running"`, `post_stop_capture_state="stopped"`, `capture_error=null`, **`packets_captured=1080`, `packets_processed=1080`, `packets_dropped=0`, `flows_emitted=8`, `total_flows_processed_pipeline=8`**, `active_devices=1`, `verified_devices=0`, `mac_derived_devices=0`. | **VERIFIED** |
| Live `Wi-Fi` Browser Dashboard Capture (`http://localhost:8511/`) | Native Windows 11 + Live Streamlit (`candidate_004_cse2018_l3_dos`) | Running screenshot `live_monitor_running.png`: `Capture State: RUNNING`, `Interface: Wi-Fi`, `Packets Captured: 1296`, `Processed: 1296`, `Dropped: 0`, `Active Flows: 48`, `Emitted: 13`, `Capture Errors: 0`, `Buffered Flows: 13`, `Flagged in View: 8`. After `Stop Capture`: `CAPTURE: STOPPED (Wi-Fi)`, `1339` captured, `1339` processed, `0` dropped, `0` active flows, `71` emitted. | **VERIFIED** |
| Live `Loopback Pseudo-Interface 1` Capture (`candidate_005_cse2018_l3_cal`) | Native Windows 11 + `flagged_only` SHAP | `capture_state="stopped"`, `packets_captured=187`, `flows_emitted=25`, `flows_processed_pipeline=25`, zero `TreeExplainer` errors after `FrozenEstimator` unwrap fix. | **VERIFIED** |
| Missing Interface (`NonExistentNIC_999`) | Native Windows 11 (`DashboardDataService` LIVE) | `mode="LIVE"`, `capture_state="error"`, `no_demo_fallback=true`, explicit 9-NIC error message. | **VERIFIED** |
| Restricted Permissions Probe | Sandboxed Windows Process (`BypassSandbox: false`) | `OSError: \Device\NPF_Loopback: You don't have permission... (Admin-only Mode)`; `NetworkCollector('Wi-Fi')` raised `InterfaceNotFoundError`; clean `error` state without crash. | **VERIFIED** |

---

## 3. SQLite Persistence & Restart Validation (Preserved Scratch Databases)

Verified in `task-1984` via non-destructive temporary copies (including `-wal` / `-shm`) of the preserved multi-session live scratch databases (`m11_final_baselines.db` + `m11_final_incidents.db`) across two consecutive `DashboardDataService` startup/shutdown cycles:

- **Persisted Incidents Cycle 1 -> Cycle 2:** `109` -> `109` (`exact_order_preserved: true`)
- **Boundary Incident IDs & Timestamps:** First `inc-0a6b5785f7` (`2026-12-26T17:04:36.684090+00:00`), oldest retained `inc-d274a0a327` (`first_seen` spanning Dec 25 -> Dec 26 sessions)
- **Tracked Scopes & Rehydrated Alerts:** `tracked_device_scopes=3` (`Wi-Fi`, `mac:a8:93:4a:0d:1a:9b`, `mac:9e:86:49:a8:56:14`), `active_alerts_rehydrated=109`
- **Preserved Provenance:** `bundle_versions: ["2.0.0-cse2018-l3-dos-004"]`, `origins: {"direct_ml": 92, "session_context_inherited": 14, "uncertain_missing_context": 3}`
- **Corrupted DB Resilience:** `corrupt_incidents.db` (`test_m11_live_integration.py` + host audit): `pipeline_survived_without_crash=true`, `degraded_monitoring=true`, `persistence_errors=1`, clean `Incident SQLite persistence error` surfacing without worker crash.

---

## 4. Explicit Model Profile Validation (`003`, `004`, `005`, `baseline-only`)

Executed cleanly through `DashboardDataService.set_model_profile()` against `D:\NetSentinelDatasets\models\v2`:

- `candidate_003_cse2018_l3`: `ml_available=true`, `2.0.0-cse2018-l3-003`, schema `2.0.0` (`6a7f1cf1b36f...`), `l3_ip_total`, policy `2.0.0-val-optimized` (`attack_threshold=0.3`), `rf_binary`=`isotonic (cv=3)`, `xgb_binary`=`sigmoid (cv=3)`.
- `candidate_004_cse2018_l3_dos`: `ml_available=true`, `2.0.0-cse2018-l3-dos-004`, schema `2.0.0` (`6a7f1cf1b36f...`), `l3_ip_total`, policy `2.0.0-val-optimized` (`attack_threshold=0.22`), `rf_binary`=`uncalibrated_fallback`, `xgb_binary`=`isotonic (cv=3)`.
- `candidate_005_cse2018_l3_cal`: `ml_available=true`, `2.0.0-cse2018-l3-cal-005`, schema `2.0.0` (`6a7f1cf1b36f...`), `l3_ip_total`, policy `2.0.0-m10-cal-val-governed` (`attack_threshold=0.35`), `rf_binary`=`isotonic (n_calibrated_folds=1)`, `xgb_binary`=`isotonic (cv=3)`.
- `baseline-only` / `nonexistent_bundle_xyz`: Safe `ml_available=false`, `unavailable-baseline-only` fallback with explicit warning (`warnings` populated cleanly).

---

## 5. Browser Verification & Pagination Details

- **Paginated Threat Detection UI (`dashboard/pages/threat_detection.py`):** Renders `DEFAULT_ALERTS_PAGE_SIZE = 10` cards (`[10, 25, 50, 100]` selectable) and page navigation while computing KPI metrics and filters over 100% of `snapshot.active_alerts` (`109` active alerts retained cleanly on Page 1–11).
- **Verified Browser Pages (`candidate_004_cse2018_l3_dos`, `http://localhost:8511`):** Overview (`overview_c004_running.png`), Live Network Monitor (`live_monitor_running.png`), Device Behaviour (`device_behaviour_stopped.png`), Threat Detection (`threat_detection_paginated.png`), Incident History (`incident_history_persisted.png`), Model Insights (`model_insights_c004.png`), plus Overview after switching to `candidate_005_cse2018_l3_cal` (`overview_c005_switched.png`). All reported `hasTraceback: false`.
- **Remaining Browser Edge Gap:** Navigating back to **Model Insights** immediately after switching `Model Profile` to `candidate_005_cse2018_l3_cal` hit a `30s` Playwright `OP_TIMEOUT` / `host.sendMouse` timeout (`final_step_253.png` in `BROWSER_HOST_FACTS`), leaving interactive browser verification of **Model Insights** under `005` (`2.0.0-m10-cal-val-governed`) **PARTIALLY VERIFIED** (verified programmatically via `DashboardDataService`, `ModelManager`, and `AppTest`).

---

## 6. PCAP Replay Resource Usage & Clean Shutdown Telemetry

Measured on `Thursday-22-02-2018_UCAP172.31.69.28.pcap` (`3,556` flows, separate from live `Wi-Fi` capture) in `task-1984` + `task-1938`:

- **Sustained Replay (`block=True`):** `28 / 28` batches processed, `0` dropped batches, `sustained_queue_hwm=28` (cap `32`), `stored_incidents=45`.
- **Burst Stress (`block=False`) + `shutdown()`:** `23` burst batches (`1,444` flows) intentionally dropped and explicitly surfaced; `shutdown_ms=13810.26`, `wall_sec=33.885`, `cpu_sec=30.797`.
- **OS Working Set Memory & SQLite Sizes:** `255.95 MB -> 385.83 MB` (peak `387.40 MB`); `baseline_db_bytes=180224`, `incident_db_bytes=421888`.
- **Clean Shutdown & Zero Orphans:** `post_shutdown_pending_batches=0`, `persistence_degraded=false`, `incident_persistence.closed=true`, `threads_before=["MainThread"]`, `threads_after=["MainThread"]`; Streamlit daemon shutdown verified `PORT_8511_AFTER: False`, `ORPHAN_NETSENTINEL_PROCS: 0`.
