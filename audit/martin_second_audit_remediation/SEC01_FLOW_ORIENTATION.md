# SEC-01 Remediation — Reverse-First TCP Flow Orientation & Window Attribution

**Files & Functions Modified:**
- [flow_aggregator.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/agent/flow_aggregator.py): `FlowAccumulator.reorient_to_reverse()`, `FlowAccumulator.add_packet()`, `FlowAggregator.process_packet()`, `FlowAggregator._create_accumulator()`

## Behavior Changes
1. **Immediate Canonical Orientation (`SYN+ACK` or `verified_local_inbound`):** `_create_accumulator()` initializes `acc.src_ip/src_port/src_mac` to the inferred client endpoint (`packet.dst -> packet.src`) right away so `process_packet()` routes the server packet into `is_forward=False` (`total_bwd_*`), keeping client `src_ip` and server `dst_port` canonical from packet 1.
2. **Deferred Multi-Packet Reorientation (`reorient_to_reverse()`):** When mid-stream packets accumulate before handshake proof (`_direction_confirmed=False`) and a subsequent pure `SYN` (reverse direction) or `SYN+ACK` (current forward direction) identifies the initiator, `reorient_to_reverse()` atomically swaps `(src_ip, dst_ip)`, `(src_port, dst_port)`, `(src_mac, dst_mac)`, `total_fwd/bwd_packets`, `total_fwd/bwd_bytes`, `fwd/bwd_len_stats`, `fwd/bwd_iat_stats`, `last_fwd/bwd_ts`, `fwd/bwd_fin_seen`, and `_saw_fwd/bwd_syn` before counting the resolving packet (zero double-counting).
3. **Clean `WindowAggregator` Attribution:** `WindowAggregator.record(acc.src_ip, acc.dst_port, ts)` runs ONLY once `_direction_confirmed=True` and `not _ambiguous_handshake`, ensuring neither reverse-first `SYN+ACK` nor unconfirmed mid-stream server packets ever pollute the remote server's source port window.
4. **Mid-Stream Unknown Flows:** Flows lacking handshake or `local_macs` proof stay `unverified_midstream` with `verified_mac=None`.

## Tests & Remaining Limitations
- **Regression Test (`test_sec01_reverse_first_orientation_window_and_downstream_baseline`):** Fails on `36112d5` (`'93.184.216.34' == '192.168.1.10'`); passes after remediation, verifying warmed client HTTPS baselines report `is_anomalous_drift=False` and `server_ip_win=1` on reverse-first HTTPS flows. Also verified in `test_p1` Case B & Case D.
- **Limitation:** Mid-stream flows with no TCP handshake flags and no `local_macs`/`device_id` remain intentionally in first-seen unverified orientation (`unverified_midstream`).
