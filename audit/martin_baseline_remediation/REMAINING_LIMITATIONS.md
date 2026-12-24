# Remaining Limitations & Operational Boundaries

**Branch:** `feature/martin-baseline-audit-fixes`  
**Environment:** `python 3.14.5`, `scapy 2.8.0` installed in `.venv` (`python -m pip check` passes cleanly after installing `scapy`).

---

## 1. Real-World Data & Live Network Gaps

1. **Real Datasets Not Verified:** Raw CIC-IDS2017, CSE-CIC-IDS2018, and UNSW-NB15 CSV datasets, as well as Ayush's pre-trained bundles (`models/v2/candidate_001..003`), are absent from this local repository. Full real-dataset preparation and evaluation reproduction remain **Still pending**.
2. **Live NIC & Real PCAP Validation Not Verified:** While `scapy 2.8.0` was installed and tested against real constructed `scapy` L2/L3/L4 `Ether/IP/IPv6/TCP/UDP` packet objects in unit tests, live packet sniffing on an OS interface (requiring Npcap/libpcap privileges) and real multi-device LAN PCAP replay calibration (`l3_ip_total` vs `l4_payload_only`) remain **NOT VERIFIED**.

## 2. Structural & Environmental Protocol Limitations

1. **MAC Randomization Fragmentation (`AUD-03`):** `normalize_mac_address()` and `is_locally_administered_mac()` flag IEEE 802 LAA/randomized MACs explicitly (`mac_randomized_warning`), preventing silent over-trust, but passive L2-only observation cannot cryptographically link two rotated randomized MACs to one physical device without external DHCP/MDM/agent `device_id` correlation.
2. **NAT / Proxy Aggregation:** Traffic observed strictly behind a NAT router shares one WAN IP/MAC; `device_id` or inside-LAN visibility is required to isolate endpoints behind NAT.
3. **Mid-Stream Bidirectional Flow Attribution:** If packet capture begins mid-session on a server reply (`SYN+ACK` without seeing initial `SYN`), `FlowAccumulator` sets forward direction to the first seen packet (`test_network_collector` contract) while inferring initiator L2 `src_mac` across forward `Ether.src` / backward `Ether.dst`.
4. **Legitimate Step-Change Baseline Lockout (`AUD-10`):** Sustained sudden legitimate software updates remain isolated as `UNUSUAL_BEHAVIOUR` (`ANALYST_REVIEW`) until operator acknowledgement/reset (`reset_scope()`) so malware cannot bypass baseline protection by repeating anomalous behaviour.
5. **Known Global Model Limitations (Preserved Explicitly):** Audited metrics (`BOTNET` test F1 = `0.0000`, 2018 binary F1 = `0.1121` / FPR = `24.06%`, Feature 28 PSI = `11.54`, `l4_payload_only` vs `l3_ip_total`) still apply to CIC-IDS2017 supervised weights.
