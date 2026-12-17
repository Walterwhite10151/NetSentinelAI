# VIVEK — Network Collector Test & Verification Report

**Module Owner:** Vivek Trivedi (Layer 1 — Network Capture & Flow Aggregation)  
**Branch:** `feature/vivek-network-capture`  
**Contract Version:** `2.0.0` (`CollectorProtocol`, `RawNetworkFlow`)  
**Date:** 2026-12-17  

---

## 1. Implementation Status

All components of Vivek's passive network collection layer are implemented inside `agent/` and tested in `tests/test_network_collector.py`:

| Component | File | Status |
|---|---|---|
| Package Exports | `agent/__init__.py` | Implemented |
| Cross-Platform Capture & NIC Adapter | `agent/platform_adapter.py` | Implemented (`Windows`, `Linux`, `macOS`) |
| Rolling Destination-Port Window | `agent/window_aggregator.py` | Implemented (`60s` sliding window, bounded memory) |
| Bidirectional O(1) Flow Aggregator | `agent/flow_aggregator.py` | Implemented (Welford `ddof=0` stats, `24h` cap, TCP teardown) |
| Collector Orchestrator (`CollectorProtocol`) | `agent/network_collector.py` | Implemented (bounded queues, safe start/stop, metrics) |
| Unit & Contract Tests | `tests/test_network_collector.py` | Implemented (`16` tests passing) |

**Passive Security Guarantee:** Never injects packets, blocks traffic, alters firewall rules, performs active scanning, stores L4 payloads, or transmits captured traffic externally. Default `promiscuous=False`.

---

## 2. Dependencies & Cross-Platform Capture Requirements

Updated `requirements.txt` with `scapy>=2.5.0` and platform instructions:

- **Required for live packet capture:** `scapy>=2.5.0` (verified with `scapy==2.8.0` in `.venv`).
- **Optional for richer NIC metadata (IP addresses, link state, MAC):** `psutil>=5.9.0` (kept optional in `requirements.txt`; `PlatformAdapter` falls back cleanly to Scapy, `/sys/class/net`, `ifconfig -l`, and stdlib `socket.if_nameindex()`).
- **Missing-dependency handling:** When `scapy` or system pcap drivers are absent, `ScapyCaptureBackend` raises `CaptureDependencyError` with OS-specific setup instructions rather than crashing.

### Platform Requirements
- **Windows:** Install [Npcap](https://npcap.com/) with **WinPcap API-compatible mode** enabled. Run in an Administrator terminal or enable non-admin capture during Npcap installation.
- **Linux:** Install `libpcap` (e.g., `sudo apt install libpcap-dev`). Run as root or grant capabilities to Python:
  `sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)`
- **macOS:** Uses built-in `libpcap` + `/dev/bpf*`. Requires `sudo` or Wireshark `ChmodBPF` so `/dev/bpf*` is readable by the non-root user.

---

## 3. macOS Test Environment

- **OS:** `macOS-27.2.1-arm64-arm-64bit-Mach-O`
- **Python (`.venv`):** `Python 3.14.5` (`requires-python = ">=3.11"` in `pyproject.toml`)
- **Installed in `.venv` for collector verification:** `scapy==2.8.0`, `numpy==2.5.5`, `pandas==3.1.2`, `pydantic==2.14.4`, `pytest==9.2.0`
- **BPF device permissions on host:** `/dev/bpf0`, `/dev/bpf1` owned by `root:wheel` with mode `0600` (`crw-------`), no `ChmodBPF` installed.

---

## 4. Real macOS Packet-Capture Results (vs Synthetic Tests)

### 4.1 Real Host Interface Discovery & Live Capture Attempt (`scapy==2.8.0`)
- **Interface Discovery (unprivileged, real host):** `PlatformAdapter().list_interfaces()` discovered **19** interfaces (`lo0`, `gif0`, `stf0`, `anpi1`, `anpi0`, `en3`, ..., `en0`). `PlatformAdapter().resolve_interface()` auto-selected **`en0`**.
- **Live Capture Initialization (`NetworkCollector.start()` on `en0`):** Failed cleanly with `CapturePermissionError` because `/dev/bpf0` is restricted to `root` (`0600`):
  > `Permission denied capturing on interface 'en0' (macos): Permission denied: could not open /dev/bpf0. Make sure to be running Scapy as root ! (sudo). Run with sudo or install Wireshark/ChmodBPF so /dev/bpf* is readable by your user.`
- **Resource Cleanup After Error:** Verified `collector.is_running is False` and `collector.resolved_interface is None` after the permission failure, with worker thread cleanly joined.
- **Real Scapy Packet Object Parsing (`scapy.layers`):** Constructed real `Ether / IP / TCP`, `Ether / IP / UDP`, and `Ether / IPv6 / ICMPv6EchoRequest` frames using `scapy==2.8.0` and verified `parse_scapy_packet()` extracts exact IP-layer lengths (`140`, `48`, `64` bytes), strictly excluding the 14-byte Ethernet L2 header.

> **Important Distinction:** Live wire reception on macOS `/dev/bpf*` could **not** complete without `sudo` or `ChmodBPF`. All flow-assembly and protocol tests below were verified using synthetic/mocked packet inputs and real `scapy==2.8.0` packet objects, **not** privileged live wire capture.

---

## 5. Focused Pytest & Contract Compatibility Results

Executed inside `.venv` (using `detection` namespace shim to avoid `detection/__init__.py` importing uninstalled `shap`/`xgboost`):

```bash
.venv/bin/python -c "import sys, types, pathlib, pytest; m = types.ModuleType('detection'); m.__path__ = [str(pathlib.Path('detection').resolve())]; sys.modules['detection'] = m; raise SystemExit(pytest.main(['--noconftest', '-v', 'tests/test_network_collector.py', 'tests/test_schema_and_contracts.py']))"
```

- **Result:** **`20 passed, 0 failed in 1.30s`**
  - `tests/test_network_collector.py`: **16/16 passed** (interface discovery & fallbacks, missing/down interfaces, OS permission/dependency/backend errors, `ScapyCaptureBackend` `store=False` & async exception handling, TCP/UDP/IPv6/TSO parsing, bidirectional aggregation, `ddof=0` length & IAT stats, TCP flags, idle/FIN/RST/24h expiration, bounded `WindowAggregator` & anti-reply-inflation, queue overflow drops, repeated `start()`/`stop()`, malformed packets, `CollectorProtocol` conformance, and canonical 28-feature matrix validation).
  - `tests/test_schema_and_contracts.py`: **4/4 passed** (canonical schema v2.0.0 integrity, bounds validation, `DecisionPolicy` passive actions, `ProcessedFlowBatch` alignment).
- **Compilation (`py_compile`):** Passed with exit code `0` on all 5 `agent/` files and `tests/test_network_collector.py`.

---

## 6. Resource Consumption & Reliability Benchmark

Measured in `.venv` using `tracemalloc` over **5,000** packets across **250** source IPs and **2,000+** distinct 5-tuple flows with bounded limits (`packet_queue_size=256`, `flow_queue_size=256`, `max_active_flows=500`, `max_tracked_sources=500`, `idle_timeout_sec=10.0`) followed by `flush_expired()`:

- **Elapsed time:** `0.291 s`
- **Active flows after expiration:** `0`
- **Tracked window sources:** `250` (bounded under `max_tracked_sources=500`)
- **Flows emitted into queue:** `256` (strictly capped at `flow_queue_size=256`)
- **Excess flows dropped cleanly without blocking:** `4,744` (`flows_dropped_queue_full`)
- **Traced Python memory:** `1,136.5 KB` current, `2,815.2 KB` peak (~`2.75 MB`)

---

## 7. Windows & Linux Verification Requirements

Neither Windows nor Linux was executed directly on this macOS machine; both are currently verified via unit-test mocks and cross-platform adapters:

- **Windows Verification Steps:**
  1. Install Npcap (WinPcap API-compatible mode) and `pip install -r requirements.txt` (optionally `psutil`).
  2. Run `pytest tests/test_network_collector.py`.
  3. Run a short passive capture on the active NIC (`Ethernet` / `Wi-Fi`) and confirm `RawNetworkFlow` emission and clean `stop()`.
- **Linux Verification Steps:**
  1. Install `libpcap-dev`, `pip install -r requirements.txt`, and grant `CAP_NET_RAW,CAP_NET_ADMIN` (or run test in an isolated root namespace).
  2. Run `pytest tests/test_network_collector.py`.
  3. Run a passive capture on `eth0` / `any` and verify `RawNetworkFlow` emission and clean `stop()`.

---

## 8. Remaining Limitations

1. **Privileged live capture not executed on macOS/Windows/Linux:** Unprivileged macOS `/dev/bpf*` access is blocked (`crw------- root wheel`), and Windows/Linux hosts were not available locally.
2. **Kernel ring-buffer drop counter (`backend_packets_dropped`):** `ScapyCaptureBackend.get_stats()` returns `None` for kernel-level drops because Scapy's `AsyncSniffer` does not expose uniform OS pcap drop stats across all backends; collector queue drops (`packets_dropped_queue_full`, `flows_dropped_queue_full`) are tracked accurately.
3. **Full `pytest` suite (`detection/` ML tests):** Requires installing the full ML stack (`shap`, `xgboost` + `libomp`, `scikit-learn`, `joblib`, `streamlit`) and integrating Divy's preprocessor module (`PreprocessorProtocol`).
