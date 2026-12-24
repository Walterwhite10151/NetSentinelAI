# SEC-06 Remediation — Simultaneous TCP SYN & Retransmission Handling

**Files & Functions Modified:**
- [flow_aggregator.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/agent/flow_aggregator.py): `FlowAccumulator._saw_fwd_syn`, `_saw_bwd_syn`, `_ambiguous_handshake`, `add_packet()`
- [feature_engineering.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/data_pipeline/feature_engineering.py): `FeatureEngineer.transform_raw_flows()`
- [local_baseline.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/detection/local_baseline.py): `LocalBaselineTracker.resolve_scope_for_metadata()`

## Behavior Changes
1. Separated directional SYN flags (`_saw_fwd_syn` vs `_saw_bwd_syn`).
2. Same-direction `SYN` retransmission preserves the initial verified initiator MAC (`verified_syn` / `verified_syn_reversed`); `SYN+ACK` retransmission preserves `verified_synack_reversed`.
3. Opposite-direction pure `SYN` when `_saw_fwd_syn` is already `True` flags `_ambiguous_handshake=True`, clears `verified_mac=None`, sets `identity_status="ambiguous_simultaneous_syn"`, stops `WindowAggregator` from blaming either peer, and preserves bidirectional packet counts (`total_fwd_packets`, `total_bwd_packets`).
4. Both `FeatureEngineer` and `LocalBaselineTracker` treat `ambiguous_simultaneous_syn` as explicitly unverified (interface fallback, never `mac:`).

## Tests & Remaining Limitations
- **Regression Test (`test_sec06_simultaneous_tcp_syn_and_retransmissions`):** Fails on `36112d5` (`'verified_syn_reversed' == 'ambiguous_simultaneous_syn'`); passes after remediation for `SYN` retransmission, `SYN+ACK` retransmission, simultaneous open, and downstream fallback.
- **Limitation:** Simultaneous TCP open with explicit `local_macs` still retains the configured local NIC MAC if only one side matches `local_macs`, while pure stateless simultaneous `SYN` downgrades cleanly to interface fallback.
