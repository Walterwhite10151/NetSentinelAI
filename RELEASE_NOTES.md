# Release Notes — NetSentinel AI 2.0.0

**Release Branch Snapshot:** `feature/martin-v2-production-release` (frozen production-grade local release candidate with documented scope restrictions)

## Highlights

- **M16 False-Positive & Teardown Remediation:**
  - Added `uncalibrated_estimator_guard` so an uncalibrated estimator alone cannot escalate a low-probability calibrated peer into `MALICIOUS` (routes to `UNCERTAIN_REVIEW`).
  - Added `ood_override_min_binary_prob` (`0.70`) and `NIC_SEGMENT_COALESCING_DETECTED` tagging when packet lengths exceed `1514B` (Windows RSC/LRO bursts) instead of misclassifying moderate OOD traffic.
  - Added `TEARDOWN_ESCALATION_GUARD` to hold reverse 1-packet teardown fragments from ambiguous/low-confidence parent sessions in `UNCERTAIN_REVIEW` without disrupting high-confidence session continuation.
  - Surfaced passive `investigation_guidance` cleanly in alerts and the Threat Detection page.
- **Deterministic Adaptive Model Selection (`ModelSelectionPolicy`):**
  - Evaluates model availability, SHA-256 checksums, Schema `2.0.0`, `l3_ip_total` parity, estimator calibration quality, validation provenance, deployment mode (`endpoint` vs `network_sensor`), and free host RAM (`>= 256 MB`).
  - Preserves explicit manual overrides and safe `local-baseline-only` fallback with full dashboard auditability.
- **Shuffled-CV Calibration Fix & Remediated Bundle (`candidate_006_cse2018_l3_cal`):**
  - Fixed chronological capture-order distortion in `CalibratedClassifierCV` by using deterministic shuffled `StratifiedKFold(shuffle=True, random_state=42)` in `training/calibration.py` and JSON-safe fold serialization in `detection/model_manager.py`.
  - Exported `candidate_006_cse2018_l3_cal` (`2.0.0-cse2018-l3-cal-006`) using `train.npz` and `val.npz` strictly: all 4 supervised slots CV=3 shuffled isotonic calibrated, `0.000328` operational FPR on `test.npz` (`1` FP on `3,045` benign flows), `0.998791` F1 on held-out `botnet_host_29`, and `0` `MALICIOUS` false alarms on the `927`-flow M16 ambient Wi-Fi replay.
- **Endpoint & Network Sensor Deployment Modes + Cross-Platform Tooling:**
  - Added first-class `endpoint` (`local_nic`) and `network_sensor` (`span_mirror` / `network_tap`) support across `PlatformAdapter`, `NetworkCollector`, `DashboardDataService`, `start_netsentinel.py`, and the Streamlit sidebar.
  - Fixed a leaked `sqlite3.Connection` handle on corrupt DB init failure in `detection/alert_store.py` (preventing Windows `WinError 32` restore locks).
  - Added `configs/default_config.json`, `scripts/install.ps1`, `scripts/install.sh`, `scripts/init_db.py`, `scripts/verify_bundles.py`, `scripts/demo_release_workflow.py`, and complete 11-document release documentation.

## Explicit Release Restrictions

- **`PORT_SCAN`:** `NOT VERIFIED` (zero dataset support).
- **Unseen-host `Slowloris`:** `NOT VERIFIED` (single host pair in CSE-CIC-IDS2018).
- **macOS Physical Capture:** `BLOCKED` (no physical macOS host in test environment).
- **Linux Live Capture & Physical SPAN Switch Mirror:** `PARTIALLY VERIFIED` / `BLOCKED` without full Linux runtime packages, `CAP_NET_RAW`, or external managed SPAN hardware.
