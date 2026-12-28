# Final Architecture Specification — NetSentinel AI 2.0 (Frozen Release)

Architecture freeze state recorded after Round 1 engineering, Round 2 validation, and Round 3 hardening.

## Component Map

- **Capture & OS Abstraction:**
  - `agent/platform_adapter.py`: Cross-platform interface discovery, Npcap/libpcap/BPF environment inspection, `check_capture_environment()`, 802.1Q VLAN parsing, L3 IP length extraction, exception classification.
  - `agent/network_collector.py`: Thread-safe passive packet collector, `deployment_mode` (`endpoint` / `network_sensor`), `capture_topology` (`local_nic` / `span_mirror` / `network_tap`), RSC `>1514B` packet tracking, bounded packet queue.
  - `agent/flow_aggregator.py` & `agent/window_aggregator.py`: Bidirectional 5-tuple flow builder and 60s rolling `src_unique_dst_ports_window`.
- **Schema, Preprocessing & Feature Parity:**
  - `detection/schema.py` & `data_pipeline/feature_engineering.py`: Schema `2.0.0`, hash `6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`, `l3_ip_total` parity enforcement.
- **Baselines, Model Governance & Detection:**
  - `detection/local_baseline.py`: Per-device SQLite Welford baselines with SEC-04 identity isolation and `NORMAL`-only update rules.
  - `detection/model_selection.py`: `ModelSelectionPolicy`, `AdaptiveModelSelector`, `inspect_host_environment()`.
  - `detection/model_manager.py`: SHA-256 verified bundle loader & JSON-safe calibration metadata serialization.
  - `detection/decision_engine.py`, `detection/detection_engine.py`, `detection/session_context.py`: 5-gate decision fusion, uncalibrated estimator guard, high-confidence OOD override guard, teardown escalation guard, SHAP explainability, bounded 5-tuple teardown correlation.
  - `detection/alert_store.py` & `detection/pipeline.py`: Bounded async queue pipeline, degraded monitoring telemetry, corruption-resilient WAL SQLite store.
- **Dashboard & Operations CLI:**
  - `dashboard/app.py`, `dashboard/service.py`, and `dashboard/pages/*.py`
  - `scripts/start_netsentinel.py`, `scripts/init_db.py`, `scripts/verify_bundles.py`, `scripts/manage_db.py`, `scripts/install.ps1`, `scripts/install.sh`, `scripts/demo_release_workflow.py`, `configs/default_config.json`.
