# SEC-04 Remediation — Configured Logical Device Identity vs Endpoint MAC

**Files & Functions Modified:**
- [flow_aggregator.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/agent/flow_aggregator.py): `FlowAggregator.__init__()`, `_create_accumulator()`, `add_packet()`
- [network_collector.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/agent/network_collector.py): `CollectorConfig.device_mac_map`
- [feature_engineering.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/data_pipeline/feature_engineering.py): `FeatureEngineer.transform_raw_flows()`
- [local_baseline.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/detection/local_baseline.py): `LocalBaselineTracker.resolve_scope_for_metadata()`

## Behavior Changes
1. Removed the unsafe copy `verified_mac = packet.src_mac` when `dev_id` was configured: `verified_mac` is populated ONLY when `local_macs`, `device_mac_map`, or verified TCP/UDP initiator proof establishes the local client MAC.
2. Server-first mid-stream flows with `default_device_id` and no endpoint proof keep logical `device_id`, set `verified_mac=None`, and report explicit provenance `identity_status="configured_unverified_endpoint"`.
3. Added `device_mac_map` for explicit per-MAC logical device ID assignment across both outbound and inbound flows, and prevented `default_device_id` from merging distinct endpoints whenever multiple `local_macs` are configured (or packets carry non-matching MACs alongside a single configured local MAC).

## Tests & Remaining Limitations
- **Regression Test (`test_sec04_configured_device_identity_vs_verified_mac`):** Fails on `36112d5` (`verified_mac='00:11:22:33:44:55'` server MAC stamped instead of `None`); passes across server-first `default_device_id`, client-first `SYN`, multi-MAC gateway isolation, explicit `device_mac_map`, and unlisted unknown endpoints.
- **Limitation:** When a caller specifies `packet.device_id` directly on raw L3/mid-stream packets, `FeatureEngineer` routes `host_scope` to `device:<device_id>` by explicit operator intent while preserving `verified_mac=None`.
