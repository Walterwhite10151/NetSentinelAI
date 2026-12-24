# Device Identity & Collector Propagation Fix Report (`AUD-01`, `AUD-02`)

**Modified Modules:** `agent/platform_adapter.py`, `agent/flow_aggregator.py`, `agent/network_collector.py`, `detection/contracts.py`, `data_pipeline/feature_engineering.py`, `detection/local_baseline.py`

---

## 1. Fixes Implemented

1. **Passive L2 MAC Extraction (`agent/platform_adapter.py`):**
   - Added `normalize_mac_address()` (rejecting invalid/zero/broadcast/multicast MACs) and `is_locally_administered_mac()` (detecting IEEE 802 LAA bit `0x02` often set by OS MAC randomization).
   - Added `src_mac`, `dst_mac`, and optional configured `device_id` fields to `ParsedPacket` and validated MAC formats inside `validate_parsed_packet()`.
   - Updated `parse_scapy_packet()` to extract `Ether.src` / `Ether.dst` (or `Dot3`) when an L2 header exists, degrading safely to `None` on L3-only frames, preserving IPv4/IPv6 support without active scanning.
2. **Bidirectional Attribution Through Aggregation (`agent/flow_aggregator.py`, `agent/network_collector.py`):**
   - Propagated `src_mac`, `dst_mac`, and `device_id` into `FlowAccumulator`, binding initiator `src_mac` across both forward packets (`packet.src_mac`) and reply packets (`packet.dst_mac`), and emitting them on `RawNetworkFlow`.
   - Added optional `CollectorConfig.device_id` for host-agent installations.
3. **Decoupled Interface vs. Device Identity (`detection/contracts.py`, `data_pipeline/feature_engineering.py`, `detection/local_baseline.py`):**
   - Added `FlowMetadata.interface_name` distinct from `host_scope`, `device_id`, and `src_mac`.
   - Rewrote `LocalBaselineTracker.resolve_scope_for_metadata()` precedence independently of `interface_name`:
     1. `configured_device_id` (`device_id` / verified alias)
     2. Normalized `src_mac` (`mac_derived` or `mac_randomized_warning` for LAA bit)
     3. Registered non-expired verified `ip:<src_ip>` DHCP alias (`dhcp_rebound_alias`) — **checked even when `interface_name="eth0"`**
     4. Explicit caller `host_scope` distinct from `interface_name` (`explicit_scope`)
     5. Optional `ip:<src_ip>` fallback (`ip_fallback`) when `ephemeral_ip_fallback=True`
     6. Explicit `interface_fallback_unverified` or `missing_identity_fallback`.
   - Added `ownership_status` (`verified` vs `ambiguous`) and `expires_utc` + `expire_stale_aliases()` to `device_aliases`, preventing conflicting claims from silently merging distinct devices (`ambiguous_alias_conflict`).

---

## 2. Verification & Boundaries

- **Implemented:** Yes (all 6 files updated cleanly).
- **Tested synthetically:** Yes (`test_aud01_scapy_ethernet_mac_extraction_and_shared_interface_isolation` using real Scapy `Ether/IP/TCP`, `Ether/IPv6/UDP` LAA MAC, and raw `IP/UDP` packets; `test_aud02_dhcp_alias_reassignment_ambiguity_and_expiry` testing DHCP rebinding under `eth0`, ambiguous IP conflict, TTL expiry, and unknown identity).
- **Verified against real datasets:** N/A (offline CSV datasets do not carry L2 MAC headers).
- **Verified with actual live captures:** **Still pending** (requires live OS interface with Npcap/libpcap capture on a LAN segment).
- **Still pending:** Host-specific MAC randomization longitudinal correlation (inherently multi-MAC unless an authenticated agent/router DHCP lease feed supplies `device_id`).
