# VIVEK — Network Collector Test & Verification Report

**Module Owner:** Vivek Trivedi (Layer 1 — Network Capture & Flow Aggregation)  
**Branch:** `feature/vivek-network-capture`  
**Contract Version:** `2.0.0` (`CollectorProtocol`, `RawNetworkFlow`)  
**Date:** 2026-12-18  

---

## Status Summary

| Subsystem / Verification Area | Status | Notes |
|---|---|---|
| Collector & Aggregator Implementation (`agent/`) | **VERIFIED** | `CollectorProtocol`, `RawNetworkFlow`, O(1) accumulators, bounded queues & windows. |
| Offline Scapy Packet Parsing (`scapy==2.8.0`) | **VERIFIED** | Verified IPv4/TCP, IPv4/UDP, IPv6/ICMPv6 L3+L4 lengths (excluding L2 Ethernet). |
| Focused Collector Tests (`tests/test_network_collector.py`) | **VERIFIED** | `16/16 passed` (`CollectorProtocol`, `RawNetworkFlow`, mocked OS adapters, synthetic flows). |
| Full Repository Pytest Suite (`pytest -v`) | **VERIFIED** | `39 passed in 2.25s` across all 7 test modules in `.venv`. |
| Unprivileged macOS Interface Discovery | **VERIFIED** | Discovered 19 NICs on macOS; auto-selected `en0`; `/dev/bpf0` permission error surfaced cleanly. |
| Real macOS Live Wire Packet Capture | **NOT VERIFIED** | `/dev/bpf0` & `/dev/bpf1` are `crw------- root wheel`; no ChmodBPF or passwordless `sudo`. |
| Packet-Drop & Resource Safety Benchmarks | **VERIFIED** | `0` drops under normal paced conditions (`17,551 pkt/s`); overflow drops bounded cleanly. |
| Windows Live Capture (`Npcap`) | **NOT VERIFIED** | Verified via mocked Windows adapter & error classification only; no Windows host run. |
| Linux Live Capture (`libpcap` / `AF_PACKET`) | **NOT VERIFIED** | Verified via mocked Linux adapter & error classification only; no Linux host run. |

---

## 1. Implementation Overview

Vivek's passive network collection layer is implemented in `agent/`:

- [agent/__init__.py](agent/__init__.py): Public package exports.
- [agent/platform_adapter.py](agent/platform_adapter.py): Cross-platform interface discovery (`psutil`, Scapy, `/sys/class/net`, `ifconfig -l`, `socket.if_nameindex`), `ScapyCaptureBackend` (`store=False`, startup async-exception propagation), L3/L4 passive parser `parse_scapy_packet()` (no payload storage, TSO `ip.len==0` fallback & `65,535` clamping), and OS-specific permission/dependency error classification.
- [agent/window_aggregator.py](agent/window_aggregator.py): Bounded-memory sliding 60s destination-port tracker per `src_ip` (`max_tracked_sources`, `max_ports_per_source`, periodic `cleanup()`, out-of-order timestamp handling).
- [agent/flow_aggregator.py](agent/flow_aggregator.py): Canonical bidirectional 5-tuple O(1) Welford accumulators (`ddof=0` length & IAT stats), TCP flags, forward-only window updates, `RST`/bidirectional-`FIN`/idle/`FIN`-grace/24h expiration, and `max_active_flows` LRU eviction emitting `RawNetworkFlow`.
- [agent/network_collector.py](agent/network_collector.py): `NetworkCollector` conforming to `CollectorProtocol`, bounded `_packet_queue` & `_flow_queue`, burst-batched worker loop, queue high-water & drop metrics, repeated `start()`/`stop()`, and non-restarting `collect_batch()` after explicit `stop()`.

---

## 2. Dependencies & Versions (`.venv`)

Verified with `.venv/bin/python -m pip check` (`No broken requirements found`):

- `scapy==2.8.0` (`scapy>=2.5.0` added to `requirements.txt`)
- `numpy==2.5.5`, `pandas==3.1.2`, `pydantic==2.14.4`, `pytest==9.2.0`
- `scikit-learn==1.10.0`, `xgboost==3.4.1`, `shap==0.54.1`, `joblib==1.6.0`, `streamlit==1.68.0`
- `psutil>=5.9.0` documented as optional in `requirements.txt` (not required; fallback interface discovery works without it).

---

## 3. Environment Details

- **OS:** `macOS-27.2.1-arm64-arm-64bit-Mach-O`
- **Python (`.venv`):** `Python 3.14.5` (`requires-python = ">=3.11"` in `pyproject.toml`)
- **BPF Devices:** `/dev/bpf0`, `/dev/bpf1` owned by `root:wheel` (`crw-------`); Wireshark `ChmodBPF` is not installed.

---

## 4. Full Pytest & Focused Collector Results (`VERIFIED`)

Executed inside `.venv`:

```bash
.venv/bin/python -m pytest -v
```

- **Full-Suite Result:** **`39 passed in 2.25s`** (`0` failed, `0` skipped, `0` errors)
  - `tests/test_network_collector.py`: **16/16 passed** (interface discovery & fallbacks, missing/down interfaces, OS permission/dependency/backend errors, `ScapyCaptureBackend` `store=False` & async exception handling, TCP/UDP/IPv6/TSO parsing, bidirectional aggregation, `ddof=0` length & IAT stats, TCP flags, idle/FIN/RST/24h expiration, bounded `WindowAggregator` & anti-reply-inflation, queue overflow drops, repeated `start()`/`stop()`, malformed packets, `CollectorProtocol` conformance, and canonical 28-feature matrix validation).
  - `tests/test_schema_and_contracts.py`: **4/4 passed**
  - `tests/test_decision_engine.py`: **7/7 passed**
  - `tests/test_detection_engine_integration.py`: **2/2 passed**
  - `tests/test_explainability.py`: **2/2 passed**
  - `tests/test_local_baseline.py`: **3/3 passed**
  - `tests/test_model_manager.py`: **5/5 passed**
- **Compilation (`py_compile`):** Passed (`exit code 0`) on all 5 `agent/` files and `tests/test_network_collector.py`.

---

## 5. Real macOS Packet-Capture Status (`NOT VERIFIED` for Live Wire Capture)

- **Interface Discovery (`VERIFIED` on host):** `PlatformAdapter().list_interfaces()` found 19 interfaces on macOS and `resolve_interface()` auto-selected `en0`.
- **Live Capture Initialization:** Calling `NetworkCollector(CollectorConfig(interface="en0")).start()` cleanly raised `CapturePermissionError`:
  > `Permission denied capturing on interface 'en0' (macos): Permission denied: could not open /dev/bpf0. Make sure to be running Scapy as root ! (sudo). Run with sudo or install Wireshark/ChmodBPF so /dev/bpf* is readable by your user.`
- **Verification of Failure Cleanup:** `collector.is_running == False` and `collector.resolved_interface is None`.
- **Why Live Capture Remains `NOT VERIFIED`:** Neither `ChmodBPF` nor passwordless `sudo` is installed on this host, so live wire packet reception on `en0` could not be executed.

---

## 6. Offline Scapy Packet-Parsing Results (`VERIFIED`)

Constructed real `scapy==2.8.0` frames (`Ether / IP / TCP`, `Ether / IP / UDP`, `Ether / IPv6 / ICMPv6EchoRequest`) and verified `parse_scapy_packet()`:
- `Ether / IP(140B) / TCP` → `ip_len = 140` (14-byte L2 Ethernet header excluded)
- `Ether / IP(48B) / UDP` → `ip_len = 48`
- `Ether / IPv6(64B) / ICMPv6EchoRequest` → `protocol = "ICMP"`, `ip_len = 64`

*(Offline parsing and mocked OS tests are strictly separated from live wire packet capture.)*

---

## 7. Packet-Drop Investigation & Synthetic Benchmarks (`VERIFIED`)

**Root Cause of Earlier `flow_queue` Drops:** In the initial overload benchmark, **0 packets were dropped by `_packet_queue`**; `4,744` emitted flows were dropped by `_flow_queue(maxsize=256)` because the benchmark intentionally fed `5,000` unique single-packet flows (`max_active_flows=500`) **without any `collect_batch()` consumer**, causing `4,500` capacity evictions and saturating `_flow_queue`.

Measured with `tracemalloc` and `time.process_time()` on Python `3.14.5` (synthetic `ParsedPacket` streams):

| Scenario | Condition | Sent | Recv | Proc | Pkt Drop | Flow Emit | Flow Drop | Cap Evict | Throughput | CPU Time | Peak Mem | Active End |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **S1** Normal Paced (`q=10000/5000`) | Active consumer, paced | 5,000 | 5,000 | 5,000 | **0** | 500 | **0** | 0 | **17,551 pkt/s** | 0.128s | 2,137.4 KB | 0 |
| **S2** Unpaced Burst (`q=1024/1024`) | Active consumer, 0ms sleep | 5,000 | 3,192 | 3,192 | 1,808 | 500 | 0 | 0 | **15,156 pkt/s** | 0.105s | 2,086.5 KB | 0 |
| **S3** Flow-Queue Overload (`flow_q=256`) | **No consumer**, 5k unique flows | 5,000 | 5,000 | 5,000 | 0 | 256 | **4,744** | 4,500 | **17,254 pkt/s** | 0.290s | 3,977.0 KB | 0 |
| **S4** Tiny Packet-Queue Overload (`pkt_q=64`) | Active consumer, 0ms sleep | 5,000 | 385 | 385 | 4,615 | 209 | 0 | 0 | **2,391 pkt/s** | 0.053s | 824.3 KB | 0 |

---

## 8. Windows & Linux Setup Instructions (`NOT VERIFIED` on Target OS)

### Windows
1. Install [Npcap](https://npcap.com/) with **WinPcap API-compatible mode** enabled.
2. Run in an Administrator terminal (or enable non-admin Npcap capture during installation).
3. Install dependencies: `pip install -r requirements.txt` (optionally `pip install psutil`).
4. Missing Npcap/privileges raises `CaptureDependencyError` or `CapturePermissionError` with Windows guidance.

### Linux
1. Install system libpcap: `sudo apt install libpcap-dev` (or distro equivalent).
2. Install dependencies: `pip install -r requirements.txt` (optionally `pip install psutil`).
3. Grant capture capabilities (`sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)`) or run with elevated privileges.
4. Missing libpcap/capabilities raises `CaptureDependencyError` or `CapturePermissionError` with `setcap` guidance.

---

## 9. Remaining Limitations
1. **macOS Live Capture:** Requires Wireshark `ChmodBPF` or `sudo` for `/dev/bpf*` access (`NOT VERIFIED` live on wire).
2. **Windows & Linux Live Capture:** Tested via mocks only (`NOT VERIFIED` on real Windows/Linux hosts).
3. **Kernel Ring Drops:** `ScapyCaptureBackend.get_stats()["packets_dropped"]` returns `None` when Scapy does not expose OS kernel ring drops.
