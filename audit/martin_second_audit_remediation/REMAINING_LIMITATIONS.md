# Remaining Limitations & Verification Boundaries

1. **No Live Network Capture or Real Multi-Device PCAP Execution:** All `SEC-01`..`SEC-08` tests and existing collector/e2e suites ran against constructed deterministic synthetic Scapy/Python packets; live Npcap/libpcap/BPF packet capture and real multi-device PCAP replay remain **NOT VERIFIED**.
2. **No Real CIC-IDS2017 / CSE-CIC-IDS2018 Dataset Execution:** Raw datasets and saved model bundles under `models/v2/` are absent locally, so real-world detection accuracy, calibration, and byte-semantics parity (`l4_payload_only` vs `l3_ip_total`) remain **NOT VERIFIED** here.
3. **Linux / macOS Runtime & Python 3.11 Untested Locally:** This audit environment is Windows `win32` with Python `3.14.5`; Python `3.11` is not installed locally and Linux/macOS live capture backends were not executed live.
4. **Protocol-Level Identity Limits:**
   - Mid-stream TCP flows without `SYN`/`SYN+ACK` and stateless/nonstandard-port/peer-to-peer UDP flows cannot prove endpoint ownership passively without `CollectorConfig.local_macs` or `device_mac_map` and therefore stay unverified (`interface_fallback_unverified` / `unverified_stateless_fallback`).
   - L2 MAC randomization creates separate `mac:<addr>` scopes unless linked to a configured `device_id` or `device_mac_map` / alias.
5. **Process-Local Eviction Counters & Pinned Table Bounds:** `evictions_performed`, `evictions_deferred`, and `last_capacity_pressure_note` reset to `0`/`None` across SQLite reopen (whereas `tracked_scopes`, `pinned_scopes`, `capacity_pressure_active`, and `current_deferred_excess` persist in SQLite). `pin_scope()` and `register_device_alias()` remain unbounded administratively.
