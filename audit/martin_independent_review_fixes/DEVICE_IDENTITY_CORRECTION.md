# Device Identity Correction Under Mid-Stream Capture (Priority 1)

## 1. Root Cause Fixed

Previously, `FlowAggregator` treated the first observed packet of a flow as forward direction and populated `FlowAccumulator.src_mac` directly from `packet.src_mac`. Upstream baseline resolution (`FeatureEngineer.transform_raw_flows()` and `LocalBaselineTracker.resolve_scope_for_metadata()`) then promoted `src_mac` directly into `mac:<src_mac>`. If packet capture joined mid-session on a server reply (`SYN+ACK`, `PSH+ACK`, `ACK`, or external server UDP reply), the remote server/gateway MAC became `src_mac` and contaminated device baseline scoping.

---

## 2. Implemented Architecture

### A. Explicit Contract Separation ([contracts.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/detection/contracts.py))
Both `RawNetworkFlow` and `FlowMetadata` now separate observed L2 addresses from verified endpoint identity:
- `src_mac`: raw observed source MAC from the first-seen packet direction (not assumed to be the initiator).
- `dst_mac`: raw observed destination MAC kept separate from `src_mac`.
- `verified_mac`: set only when protocol state, explicit local interface MAC ownership (`local_macs`), or asymmetric private client -> public service UDP direction proves the local client endpoint.
- `identity_status`: explicit provenance string recording how identity was established or why it stayed unverified.

### B. Flow Aggregator Endpoint Proof ([flow_aggregator.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/agent/flow_aggregator.py) & [network_collector.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/agent/network_collector.py))
1. **Explicit Configured Identity (`configured`):** `packet.device_id` or `FlowAggregator.default_device_id` (populated from `CollectorConfig.device_id`) overrides inferred L2/protocol identity and remains preserved even if capture starts on a mid-stream server reply.
2. **Local NIC Ownership (`local_macs`):** `CollectorConfig.local_macs` forwards local MAC addresses to `FlowAggregator(local_macs=...)`. When exactly one of `(packet.src_mac, packet.dst_mac)` is in `local_macs`, `verified_mac` resolves to the local endpoint (`verified_local_outbound` or `verified_local_inbound`) without overwriting later packets in `add_packet()`.
3. **TCP Handshake Proof:**
   - Pure `SYN` (`syn and not ack`) recovers the TCP initiator (`verified_syn` when in first-seen forward direction, `verified_syn_reversed` when arriving later from the reverse direction after a mid-stream server packet, or `verified_syn_no_mac` for raw L3 packets without Ethernet headers).
   - Pure `SYN+ACK` (`syn and ack` without prior `SYN`) proves the sender is the server responder and attributes the peer endpoint (`packet.dst_mac` if first-seen forward, `packet.src_mac` if reverse client reply arrives later) as `verified_synack_reversed` or `verified_synack_client` (or `verified_synack_no_mac` when L2 MACs are absent).
   - Mid-stream TCP flows without `SYN` or `SYN+ACK` (and without `device_id`/`local_macs`) keep `verified_mac = None` and `identity_status = "unverified_midstream"`.
4. **UDP Client/Server Heuristic vs. Symmetric/Peer-to-Peer Fallback:**
   - Outbound private/link-local ephemeral client (`>= 1024`) to global well-known port (`<= 1023`) sets `verified_udp_client`.
   - Reverse inbound global well-known port (`<= 1023`) to private/link-local ephemeral port (`>= 1024`) sets `verified_udp_server_reversed` with `verified_mac = packet.dst_mac`.
   - Ambiguous/symmetric/P2P UDP flows without `device_id`/`local_macs` remain `verified_mac = None` and `identity_status = "unverified_stateless"`.

### C. Feature Engineering & Baseline Scoping ([feature_engineering.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/data_pipeline/feature_engineering.py) & [local_baseline.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/detection/local_baseline.py))
- `FeatureEngineer.transform_raw_flows()` refuses to derive `mac:<mac>` for any flow whose `identity_status` is unverified (`unverified_midstream`, `unverified_stateless`, `verified_syn_no_mac`, `verified_synack_no_mac`), falling back to `flow.interface_name`.
- `LocalBaselineTracker.resolve_scope_for_metadata()` enforces the same guard: when `is_explicit_unverified` is true, neither `src_mac` nor unverified `src_ip` aliases are trusted; it returns `(fallback_iface, "<identity_status>_fallback")` or `(fallback_iface, "interface_fallback_unverified")`.
- Direct unit callers that omit `identity_status` (default `"unspecified"`) retain backward-compatible handling via `src_mac` / `src_ip` alias lookup.

---

## 3. Verification Status

- **Synthetic Scapy & Aggregator Verification (`test_p1_midstream_synack_and_reverse_first_flow_identity`):** Verified client `SYN` first, server `SYN+ACK` first, mid-stream `PSH+ACK` first, reverse ACK followed by late `SYN`, explicit `device_id` override, inbound DNS UDP reply, ambiguous private-to-private UDP fallback, `local_macs` inbound recovery, and multiple-device/raw-L3 behavior in existing/new synthetic tests.
- **Live NIC Capture / Real Multi-Device PCAP Validation:** **Not verified** (no live capture or real PCAP dataset executed in this environment).
