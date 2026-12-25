# NetSentinel AI 2.0 — M2 Dashboard Completion Report

**Owner:** Divy  
**Milestone:** M2 — SOC Dashboard Implementation  
**Base M1 Integration Branch / Commit:** `feature/martin-baseline-audit-fixes` (`fc6451ceb1382dcaea4427b3dda7eb2c687e245e`)  
**Working Branch:** `feature/divy-dashboard`  

---

## 1. Framework Used

- **Streamlit** (`streamlit>=1.36.0`, verified on `1.69.0` with Python `3.12.10`), preserving the framework declared in `requirements.txt` and `pyproject.toml`.
- **Styling:** Custom dark SOC CSS theme (`dashboard/theme.py`) with charcoal/navy surfaces (`#0B1120`, `#111827`, `#162033`), crisp `#1E293B` borders, and restrained red/amber/green/blue status badges.

---

## 2. Pages Implemented

All six required SOC dashboard pages are implemented in `dashboard/pages/`:

1. **Overview** (`dashboard/pages/overview.py`): Monitoring status, active devices (verified vs unverified scope counts), total flows processed, confirmed malicious vs analyst-review vs anomaly counts, Critical/High/Medium alert counts, bounded network activity trend chart, recent threat classifications, recent incidents, ML availability, and explicit DEMO vs LIVE data origin.
2. **Live Network Monitor** (`dashboard/pages/live_monitor.py`): Bounded recent flow table with source/destination IP & ports, protocol, device identity & provenance, MAC, packets, bytes, duration, verdict, severity, ML status, and filters for protocol, device, severity, verdict, and search.
3. **Device Behaviour** (`dashboard/pages/device_behaviour.py`): Device inventory, verified vs MAC-derived vs unverified/interface-level identity provenance (`classify_device_identity`), MAC address, first/last seen, warmup/baseline status, anomaly evidence, and recent device alerts. Unverified/interface-level scopes are explicitly flagged and never treated as verified devices.
4. **Threat Detection** (`dashboard/pages/threat_detection.py`): Attack classification, severity, timestamp, 5-tuple flow context, affected device, decision status, supervised ML evidence, local behavioural baseline evidence, Isolation Forest/OOD evidence, DecisionBreakdown, and SHAP explainability (`ShapExplanation` with epistemic disclaimer). Strictly separates `MALICIOUS`, `UNCERTAIN_REVIEW`, `UNUSUAL_BEHAVIOUR`/`UNKNOWN_OOD`, and `NORMAL`.
5. **Incident History** (`dashboard/pages/incident_history.py`): Deduplicated incident table (incident ID, status, classification, severity, affected device, occurrences, first/last seen, latest alert), filters, full incident detail inspection tabs, and a read-only **AIRR Compatibility** panel (`AIRRCompatibilityRecord`) ready for future response-policy attachment without executing any blocking actions.
6. **Model Insights** (`dashboard/pages/model_insights.py`): ML availability, model bundle version, calibration status, training provenance, supported classes, canonical feature schema version & hash, known dataset limitations, recorded validation metrics (never fabricated), and latest `ModelOutputsSummary`.

---

## 3. Files Changed / Added

- `dashboard/__init__.py`
- `dashboard/models.py` — `DashboardMode`, `DashboardState`, `OverviewMetrics`, `DeviceIdentityClassification`, `AIRRCompatibilityRecord`
- `dashboard/service.py` — `DashboardDataService`, `BoundedDashboardConsumer` (`DashboardConsumerProtocol`), bounded filtering, identity provenance classifier, AIRR placeholder builder
- `dashboard/theme.py` — Dark SOC CSS theme and color tokens
- `dashboard/components.py` — Reusable KPI cards, mode banner, verdict/severity/identity badges, empty states, live error banner, AIRR panel
- `dashboard/pages/__init__.py`
- `dashboard/pages/overview.py`
- `dashboard/pages/live_monitor.py`
- `dashboard/pages/device_behaviour.py`
- `dashboard/pages/threat_detection.py`
- `dashboard/pages/incident_history.py`
- `dashboard/pages/model_insights.py`
- `dashboard/app.py` — Main Streamlit entrypoint
- `tests/test_dashboard.py` — Unit, integration, and `AppTest` smoke tests
- `README.md` — Added Streamlit dashboard launch instructions
- `pyproject.toml` — Included `dashboard*` in package discovery
- `audit/m2_dashboard/M2_COMPLETION_REPORT.md` — This report

---

## 4. Live & Demo Integration Status

- **DEMO MODE:** Active and verified against `detection/dashboard_fixtures.py` (`build_sample_dashboard_snapshot()`). Clearly badged as `DEMO MODE — DETERMINISTIC FIXTURES`.
- **LIVE MODE:** Integrated with `NetSentinelPipeline` via `DashboardDataService` and `BoundedDashboardConsumer` (`DashboardConsumerProtocol`).
  - Explicitly surfaces initialization failures without silently falling back to demo data.
  - When no trained model bundle is present, reports `ML: UNAVAILABLE / BASELINE-ONLY` cleanly and never fabricates ML metrics or inference scores.

---

## 5. Tests Executed & Results

Executed in `.venv` (`Python 3.12.10`, `pytest 9.2.0`):

1. **Dashboard + M1 Integration Tests:**
   - Command: `.venv\Scripts\pytest.exe tests/test_dashboard.py tests/test_m1_pipeline_integration.py`
   - Result: **12 passed in 12.64s** (8 dashboard tests including `AppTest` multi-page smoke render + 4 M1 integration tests).
2. **Full Repository Test Suite:**
   - Command: `.venv\Scripts\pytest.exe -q`
   - Result: **128 passed in 88.22s** (0 failures, 0 skipped).

---

## 6. Known Limitations

- **Screenshots:** Live Streamlit server startup on `http://localhost:8501` succeeded, but automated browser screenshot capture could not attach to Chrome DevTools MCP (`DevToolsActivePort` not present because Chrome remote debugging was not enabled on the host) and headless CLI screenshot attempts did not emit image files. All 6 pages were verified via `streamlit.testing.v1.AppTest` in `tests/test_dashboard.py`.
- **AIRR:** Read-only compatibility schema (`AIRRCompatibilityRecord`) is wired into Incident Details; no automated response or firewall blocking is implemented in M2.

---

## 7. Git & Remote Push Status

- **Branch:** `feature/divy-dashboard` (created from `origin/feature/martin-baseline-audit-fixes` at `fc6451ceb1382dcaea4427b3dda7eb2c687e245e`).
- **Commit & Remote Push:** Recorded in the final delivery summary after commit/push execution.
