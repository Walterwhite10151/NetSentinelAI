# MARTIN DEVICE BASELINE ARCHITECTURE REVIEW

**Inspected Modules:**  
- [detection/local_baseline.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/detection/local_baseline.py)
- [detection/contracts.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/detection/contracts.py)
- [detection/detection_engine.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/detection/detection_engine.py)
- [detection/decision_engine.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/detection/decision_engine.py)
- [data_pipeline/feature_engineering.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/data_pipeline/feature_engineering.py)

**Tests:** [tests/test_device_baseline.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/tests/test_device_baseline.py) + [tests/test_local_baseline.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/tests/test_local_baseline.py)

---

## 1. Findings From Existing Architecture Audit

`LocalBaselineTracker` in `detection/local_baseline.py` was NOT a single global baseline — its SQLite tables (`baseline_scopes`, `baseline_feature_stats`) already keyed statistics by `host_scope` across all 28 canonical behavioural features with Welford -> EWMA transition (`max_sample_count=5000`), `5 * scale` Winsorization, flow+time warm-up, and anti-poisoning guards.

However, **five architectural gaps** prevented true per-device behavioural learning in production:
1. **Interface-Scoped Routing Instead of Device-Scoped Identity:** `FeatureEngineer.transform_raw_flows()` populated `FlowMetadata.host_scope` from `flow.interface_name` (`"eth0"` / `"global"`), causing all devices sharing a capture interface to share one baseline. Neither `RawNetworkFlow` nor `FlowMetadata` carried optional `device_id` or `src_mac`, and no DHCP IP-rebinding helper existed.
2. **Unbounded Tracked-Scope Growth:** While per-scope statistics were O(1) (28 SQLite rows per scope), `baseline_scopes` had no `max_tracked_scopes` bound against transient IP/host churn.
3. **Anomaly Pattern Blindness:** `BaselineAssessment` did not distinguish an isolated **one-off unusual flow** from **repeated anomalous behaviour** (windowed streak) or a **sudden multi-feature suspicious shift** without absorbing anomalous flows.
4. **Missing Baseline Age & Summary API:** `BaselineAssessment` omitted `first_seen_utc`, `last_seen_utc`, `baseline_age_seconds`, `recent_anomaly_count`, and `identity_source`.
5. **Coverage Gaps:** Several device-scoped scenarios (cross-device isolation on separate device profiles, DHCP IP changes, bounded memory eviction, missing identity fallback, one-off vs repeated vs sudden shift vs gradual drift) lacked explicit unit tests.

---

## 2. Implemented Architectural Enhancements

- **Separate Identity Contracts (Zero Schema Hash Change):** Added optional `device_id` and `src_mac` (`default=None`) to `RawNetworkFlow` and `FlowMetadata`; canonical 28-feature vector (`SCHEMA_VERSION = "2.0.0"`, hash `6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`) remains strictly untouched.
- **Stable Identity Resolution & DHCP Rebinding:** Added `device_aliases` SQLite table, `register_device_alias()`, `rebind_device_ip()`, and `resolve_scope_for_metadata()`:
  - Priority: `device_id` -> `src_mac` -> explicit non-generic `host_scope` -> registered DHCP IP alias -> optional ephemeral IP (explicitly tagged `src_ip_ephemeral_dhcp_warning`) -> `unidentified_device` fallback.
  - Explicitly documents NAT/shared-gateway/DHCP limitations when stable L2/inventory identity is unavailable.
- **Bounded Memory & Event History:** Added `max_tracked_scopes` (default `1000`, evicting oldest least-observed scopes across all 4 SQLite tables) and bounded `device_anomaly_events` (`<= 50` recent events/scope within `anomaly_window_seconds=900s`).
- **Drift Regime Separation:** `assess_flow()` classifies deviations into `"warming_up"`, `"none"`, `"one_off"`, `"repeated"` (`>= repeated_anomaly_threshold` in window), and `"sudden_shift"` (`>= sudden_shift_min_features` or `>= 2.5x drift_z_threshold`). Normal bounded changes gradually adapt via EWMA; confirmed `MALICIOUS`, `UNUSUAL_BEHAVIOUR`, high-IF, and high-OOD flows are strictly excluded.
- **Local-Only & Privacy Preserved:** Zero payloads stored, zero outbound telemetry, zero automatic traffic blocking (`passive_only=True`).

---

## 3. Canonical Behavioural Features Currently Leveraged

The tracker monitors all 28 canonical features locally per device:
- **Duration & Flow Frequency Rates:** `flow_duration_ms`, `flow_bytes_per_sec`, `flow_packets_per_sec`
- **Volume & Packet Size Profiles:** `total_fwd_packets`, `total_bwd_packets`, `total_fwd_bytes`, `total_bwd_bytes`, `fwd_packet_len_mean/std`, `bwd_packet_len_mean/std`, `packet_len_min/max`, `down_up_ratio`
- **Inter-Arrival Timing:** `flow_iat_mean_ms`, `flow_iat_std_ms`, `fwd_iat_mean_ms`, `bwd_iat_mean_ms`
- **TCP Control & Destination Diversity:** `syn_flag_ratio`, `ack_flag_ratio`, `fin_flag_ratio`, `rst_flag_ratio`, `psh_flag_ratio`, `dst_port_bucket`, `is_tcp`, `is_udp`, `is_icmp`, `src_unique_dst_ports_window`

*(Time-of-day diurnal bucketing can be layered in future via flow timestamps without changing the 28-feature model vector.)*
