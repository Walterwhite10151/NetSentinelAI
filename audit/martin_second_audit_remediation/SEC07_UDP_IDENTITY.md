# SEC-07 Remediation — Conservative UDP Identity Inference

**Files & Functions Modified:**
- [flow_aggregator.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/agent/flow_aggregator.py): `_is_private_or_local_ip()`, `_is_global_ip()`, `FlowAggregator._create_accumulator()`
- [feature_engineering.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/data_pipeline/feature_engineering.py): `FeatureEngineer.transform_raw_flows()`
- [local_baseline.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/detection/local_baseline.py): `LocalBaselineTracker.resolve_scope_for_metadata()`

## Behavior Changes
1. **Removed Unsolicited Inbound UDP Promotion:** Eliminated `verified_udp_server_reversed`. Any unsolicited inbound UDP packet from a remote port `<=1023` (such as `9.9.9.9:53 -> 192.168.1.20:52000`) without prior outbound flow or `local_macs`/`device_id` remains `unverified_stateless` (`verified_mac=None`, `_direction_confirmed=False`).
2. **Preserved Outbound Client Request + Matched Response:** Outbound private/CGNAT/link-local/ULA ephemeral client (`>=1024`) to public well-known server (`<=1023`) sets `verified_udp_client` (or `verified_udp_client_no_mac` when L2 MAC is absent), and matching server replies correlate to the existing verified flow (`is_forward=False`).
3. **Excluded Non-LAN Documentation Ranges:** `_is_private_or_local_ip()` and `_is_global_ip()` exclude RFC 5737 test nets (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), `2001:db8::/32`, unspecified, and multicast/broadcast addresses so synthetic documentation ranges cannot impersonate private LAN clients.

## Tests & Remaining Limitations
- **Regression Test (`test_sec07_udp_stateless_identity_and_unsolicited_inbound` & `test_p1` Case F):** Fails on `36112d5` (`'verified_udp_server_reversed' == 'unverified_stateless'`); passes across unsolicited `9.9.9.9:53`, outbound DNS + matching reply, private-to-private UDP, public-to-public UDP, RFC 5737, nonstandard port `8443`, DHCP, global IPv6, and IPv6 ULA DNS.
- **Limitation:** Nonstandard-port outbound UDP (e.g., QUIC/WireGuard `51820` or `8443`) remains `unverified_stateless` unless `local_macs` or `device_mac_map` is configured.
