# NetSentinel AI 2.0 Known Limitations & Restricted Release Scope

This release (`2.0.0`) operates with explicit, documented engineering and validation boundaries. No unverified platform, attack class, or topology is represented as verified.

## 1. Attack Taxonomy & Dataset Coverage Boundaries

- **`PORT_SCAN` (`NOT VERIFIED`):** Both the `cse2018_l3_v2` training/validation/test dataset and all local CSE-CIC-IDS2018 PCAP scenarios contain zero `PORT_SCAN` samples (`train=0`, `val=0`, `test=0`). Although `PORT_SCAN` exists in the 6-class taxonomy contract, real-world `PORT_SCAN` detection is unverified and disabled in trained multiclass probability support.
- **Unseen-Host `Slowloris` (`NOT VERIFIED`):** All Slowloris attack flows originate from a single CSE-CIC-IDS2018 host pair (`18.217.165.70` <-> `172.31.69.25`). Generalization to unseen Slowloris attack hosts has not been empirically verified.
- **`Infilteration` / Novel OOD Coverage:** `Infilteration` flows (`21` rows) are excluded from supervised class training and routed through OOD/anomaly gates (`UNKNOWN_OOD` / `UNCERTAIN_REVIEW`), rather than supervised attack classification.
- **Pre-training L4 CSVs Deprecated:** Legacy CICFlowMeter CSVs used `l4_payload_only` byte counts and lacked genuine 60-second `src_unique_dst_ports_window` calculations. Live parity (`strict_feature_parity=True`) accepts only `l3_ip_total` bundles.

## 2. Operating System & Capture Validation Boundaries

- **Windows 11 (`VERIFIED` Endpoint Live Capture):** Live Wi-Fi capture, Npcap driver detection, flow aggregation, SQLite restart persistence, and queue/degraded recovery were genuinely executed.
- **Linux (`PARTIALLY VERIFIED` on WSL2 Ubuntu):** Kernel-level `/sys/class/net` enumeration, `CapEff` capability inspection, and unprivileged `AF_PACKET` `PermissionError` failure handling executed directly on WSL2 Linux `6.18.33.2`. Full Linux Python ML/Scapy live capture in WSL2 remains **`BLOCKED`** without system `pip`/venv packages and `CAP_NET_RAW`/`sudo` privileges.
- **macOS (`BLOCKED` Physically):** No physical Apple/Darwin hardware or VM exists in the validation host environment. macOS `PlatformAdapter("macos")` and `/dev/bpf0` permission logic have unit/contract test coverage only.

## 3. Deployment Topology Visibility Boundaries

- **Endpoint NIDS (`endpoint`):** Passive client capture observes traffic terminating at or originating from the host NIC plus broadcasts. Standard Wi-Fi client adapters cannot observe other stations' unicast LAN traffic without hardware monitor/SPAN support.
- **Network Sensor NIDS (`network_sensor`, `PARTIALLY VERIFIED`):** Software promiscuous NIC open, IEEE 802.1Q VLAN tag stripping, multi-MAC isolation, and RSC >1514B handling were validated locally. Physical managed-switch SPAN/mirror port or inline hardware TAP testing in a production L2 trunk remains **`PARTIALLY VERIFIED`** (no external switch mirror port present in the test bench).

## 4. Windows NIC Receive Segment Coalescing (RSC) & Cold-Start Behaviour

- Windows Wi-Fi drivers frequently coalesce inbound TCP TLS segments (`packet_len_max > 1514` bytes), shifting L3 byte/length variance relative to uncoalesced CSE-CIC-IDS2018 lab PCAPs. Round 1 remediation adds `NIC_SEGMENT_COALESCING_DETECTED`, raises `ood_override_min_binary_prob` (`0.70`), guards against uncalibrated RF promotion, and holds ambiguous teardown stubs in `UNCERTAIN_REVIEW`.
- On cold start (unseen benign devices below `min_warmup_flows`), `LocalBaselineTracker` stays in `WARMING_UP` while `IsolationForest` / Mahalanobis OOD gates may still classify unfamiliar residential/cloud services (e.g., IPv6 TLS CDN/HTTP3 bursts) as `UNUSUAL_BEHAVIOUR` or `UNKNOWN_OOD` for passive analyst review.

## 5. Browser Live UI & Long-Duration Soak Status

- Streamlit dashboard components (`Overview`, `Live Network Monitor`, `Device Behaviour`, `Threat Detection`, `Incident History`, `Model Insights`) pass automated `AppTest` verification in this round; interactive Chrome browser verification of the newly added `ModelSelectionPolicy` & Deployment Topology sidebar widgets will be checked explicitly alongside Round 3 UI verification or documented accurately if headless/browser automation is skipped.
