# NetSentinel AI 2.0 User Guide

## Launching NetSentinel AI

Always start from the repository root with your virtual environment activated:

```bash
# Endpoint NIDS (local interface, non-promiscuous default)
python scripts/start_netsentinel.py --mode live --deployment-mode endpoint --interface "Wi-Fi"

# Network Sensor NIDS (SPAN / mirror / TAP interface, promiscuous enabled)
python scripts/start_netsentinel.py --mode live --deployment-mode network_sensor --topology span_mirror --interface "eth0"

# Offline DEMO fixture inspection (never mixes with LIVE capture)
python scripts/start_netsentinel.py --mode demo
```

Key launcher options:
- `--auto-capture`: Begin passive packet capture automatically on startup.
- `--model-profile auto | baseline-only | <candidate_dir>`: Select adaptive policy (`auto`), passive baseline drift monitoring only (`baseline-only`), or a specific candidate bundle.
- `--port 8501`: Override the Streamlit HTTP port.
- `--check-only`: Run dependency, SQLite, interface, and model compatibility checks and exit.

## Dashboard Pages

1. **Overview:** Top-level operational health (`CAPTURE RUNNING`, `DEGRADED MONITORING`, `CAPTURE ERROR`, or `DEMO FIXTURES`), device counts across all four identity tiers, flow throughput/drop counters, verdict counts, and ML/baseline status.
2. **Live Network Monitor:** Deployment mode banner (`Endpoint NIDS` vs `Network Sensor`), NIC coalescing (`RSC >1514B`) advisory banner, live packet/flow/drop/error KPIs, and filterable recent flows.
3. **Device Behaviour:** Per-device/scope baseline warm-up progress (`WARMING_UP` vs `READY`), identity confidence provenance (`VERIFIED`, `MAC_DERIVED`, `INTERFACE_FALLBACK`, `UNVERIFIED`), and drift indicators.
4. **Threat Detection:** Paginated alert cards (preserving complete incident storage underneath), verdict & severity badges, SHAP top risk/mitigating drivers, `ModelSelectionPolicy` identity attribution, triggered decision gates, and passive `investigation_guidance` steps for `UNCERTAIN_REVIEW` / `UNKNOWN_OOD`.
5. **Incident History:** SQLite-persisted alerts surviving restarts, searchable by IP/port/protocol/verdict/detection origin/bundle version.
6. **Model Insights:** Loaded bundle metadata, calibration method/fold status per estimator (`rf_binary`, `xgb_binary`, `rf_multiclass`, `xgb_multiclass`), active `DecisionPolicy` thresholds, `AdaptiveModelSelector` audit table, and documented dataset/class limitations (`PORT_SCAN` kept `NOT VERIFIED`).

## Understanding the 5 Verdicts

- **`NORMAL`:** Low attack probability, calibrated model consensus, in-distribution features, no anomalous local drift. Safe `NORMAL` non-teardown flows update the device baseline.
- **`MALICIOUS`:** High calibrated supervised agreement on an in-distribution flow (or high-confidence parent session continuation). Generates a persisted incident and advisory action (`HIGH_PRIORITY_ALERT`).
- **`UNUSUAL_BEHAVIOUR`:** Elevated Isolation Forest score or local device baseline drift without confirmed malicious classification. Useful for benign software/traffic pattern shifts without false attack alarms.
- **`UNKNOWN_OOD`:** Flow exceeds Mahalanobis feature-space OOD distance or out-of-range thresholds. NetSentinel refuses to force an unreliable known-attack label on novel traffic.
- **`UNCERTAIN_REVIEW`:** Borderline probability, RF/XGB disagreement, uncalibrated estimator abstention, missing session context on midstream TCP teardown stubs, or held `TEARDOWN_ESCALATION_GUARD` flows. Review passively using the attached `investigation_guidance` (never perform active probing or counter-scanning).
