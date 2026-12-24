# SEC-03 Remediation — Canonical Configured MAC Normalization

**Files & Functions Modified:**
- [platform_adapter.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/agent/platform_adapter.py): `normalize_mac_list()`
- [network_collector.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/agent/network_collector.py): `CollectorConfig.__post_init__()`
- [flow_aggregator.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/agent/flow_aggregator.py): `FlowAggregator.__init__()`, `FlowAggregator._create_accumulator()`

## Behavior Changes
1. Added `normalize_mac_list()` built directly on `normalize_mac_address()` so colon (`aa:bb:cc:dd:ee:01`), hyphen (`AA-BB-CC-DD-EE-01`), Cisco-dot (`aabb.ccdd.ee01`), separator-free (`AABBCCDDEE01`), and whitespace-padded forms all canonicalize identically to lowercase colon format (`aa:bb:cc:dd:ee:01`).
2. Empty/whitespace, malformed, broadcast (`ff:ff:ff:ff:ff:ff`), zero (`00:00:00:00:00:00`), and multicast entries raise explicit `ValueError` in both `CollectorConfig` and `FlowAggregator`.
3. `CollectorConfig.device_mac_map` keys and `FlowAggregator.device_mac_map` keys undergo the same strict normalization and validation.

## Tests & Remaining Limitations
- **Regression Test (`test_sec03_mac_normalization_across_collector_and_aggregator`):** Fails on `36112d5` (`('AA-BB-CC-DD-EE-01',) != ('aa:bb:cc:dd:ee:01',)`); passes for all 4 format variants matching inbound flows (`verified_local_inbound`) and rejecting all malformed/multicast test inputs.
- **Limitation:** Unicast locally administered (LAA) MACs remain valid L2 NIC addresses and are flagged downstream via `mac_randomized_warning` provenance.
