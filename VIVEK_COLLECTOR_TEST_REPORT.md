# VIVEK — Network Collector Test & Verification Report

**Module Owner:** Vivek Trivedi (Layer 1 — Network Capture & Flow Aggregation)  
**Branch:** `feature/vivek-network-capture`  
**Contract Version:** `2.0.0` (`CollectorProtocol`, `RawNetworkFlow`)  
**Date:** 2026-12-17  

---

## Status Summary

| Subsystem / Verification Area | Status | Notes |
|---|---|---|
| Collector & Aggregator Implementation (`agent/`) | **VERIFIED** | `CollectorProtocol`, `RawNetworkFlow`, O(1) accumulators, bounded queues & windows. |
| Offline Scapy Packet Parsing (`scapy==2.8.0`) | **VERIFIED** | Verified IPv4/TCP, IPv4/UDP, IPv6/ICMPv6 L3+L4 lengths (excluding L2 Ethernet). |
| Focused Collector & Contract Tests (`--noconftest`) | **VERIFIED** | `20 passed in 1.30s` (`16` collector + `4` schema/contract tests). |
| Full Repository Pytest Suite (`pytest -v`) | **FAILED** | Environment blocker: macOS lacks `libomp.dylib` required by `xgboost`. |
| Unprivileged macOS Interface Discovery | **VERIFIED** | Discovered 19 NICs on macOS; auto-selected `en0`; `/dev/bpf0` permission error surfaced cleanly. |
| Real macOS Live Wire Packet Capture | **NOT VERIFIED** | `/dev/bpf0` & `/dev/bpf1` are `crw------- root wheel`; no ChmodBPF or passwordless `sudo`. |
| Packet-Drop & Resource Safety Benchmarks | **VERIFIED** | `0` drops under normal paced conditions (`17,453 pkt/s`); overflow drops bounded cleanly. |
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

Verified with `python -m pip check` (`No broken requirements found`):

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

## 4. SHAP Dependency Issue & Resolution

- **Root Cause:** `shap>=0.46.0` was already declared in `requirements.txt`, but the initial `.venv` only had minimal packages installed (`numpy`, `pandas`, `pydantic`, `pytest`, `scapy`). Importing `detection.contracts` triggers `detection/__init__.py`, which eagerly imports `detection.detection_engine` → `detection.explainability` → `shap` (and `detection.model_manager` → `xgboost`, `scikit-learn`).
- **Resolution:** Full `requirements.txt` installation in `.venv` resolved `shap` (`shap==0.54.1` installed cleanly). However, importing `xgboost==3.4.1` on macOS still fails because system OpenMP (`libomp.dylib`, installed via `brew install libomp`) is absent on this machine.
- **Workaround Used for Isolated Collector Tests:** Pre-registering `detection` as a namespace module in `sys.modules` with `--noconftest` tests `agent/` against the real `detection/contracts.py` and `detection/schema.py` without modifying `detection/__init__.py` or suppressing ML tests.

---

## 5. Focused Pytest Results (`VERIFIED`)

Command:
```bash
.venv/bin/python -c "import sys, types, pathlib, pytest; m = types.ModuleType('detection'); m.__path__ = [str(pathlib.Path('detection').resolve())]; sys.modules['detection'] = m; raise SystemExit(pytest.main(['--noconftest', '-v', 'tests/test_network_collector.py', 'tests/test_schema_and_contracts.py']))"
```
- **Result:** **`20 passed, 0 failed in 1.30s`**
  - `tests/test_network_collector.py`: **16/16 passed**
  - `tests/test_schema_and_contracts.py`: **4/4 passed**
- **Compilation (`py_compile`):** Passed (`exit code 0`) on all 5 `agent/` files and `tests/test_network_collector.py`.

---

## 6. Full-Suite Results (`FAILED` — Environment System Library Missing)

Command:
```bash
.venv/bin/python -m pytest -v
```
- **Result:** Collection error (`exit code 2`) while loading `tests/conftest.py` → `detection/__init__.py` → `detection/model_manager.py` → `xgboost`:
  > `XGBoostError: Library not loaded: @rpath/libomp.dylib` (`brew install libomp` required on macOS).
- No failure was caused by `agent/` or `tests/test_network_collector.py`.

---

## 7. Real macOS Packet-Capture Results (`NOT VERIFIED` for Live Wire Capture)

- **Interface Discovery (`VERIFIED`):** `PlatformAdapter().list_interfaces()` found 19 interfaces on macOS and `resolve_interface()` auto-selected `en0`.
- **Live Capture Initialization:** Calling `NetworkCollector(CollectorConfig(interface="en0")).start()` cleanly raised `CapturePermissionError`:
  > `Permission denied capturing on interface 'en0' (macos): Permission denied: could not open /dev/bpf0. Make sure to be running Scapy as root ! (sudo). Run with sudo or install Wireshark/ChmodBPF so /dev/bpf* is readable by your user.`
- **Verification of Failure Cleanup:** `collector.is_running == False` and `collector.resolved_interface is None`.
- **Why Live Capture Remains `NOT VERIFIED`:** Neither `ChmodBPF` nor passwordless `sudo` is installed on this host, so live wire packet reception on `en0` could not be executed.

---

## 8. Offline Scapy Packet-Parsing Results (`VERIFIED`)

Constructed real `scapy==2.8.0` frames (`Ether / IP / TCP`, `Ether / IP / UDP`, `Ether / IPv6 / ICMPv6EchoRequest`) and verified `parse_scapy_packet()`:
- `Ether / IP(140B) / TCP` → `ip_len = 140` (14-byte L2 Ethernet header excluded)
- `Ether / IP(48B) / UDP` → `ip_len = 48`
- `Ether / IPv6(64B) / ICMPv6EchoRequest` → `protocol = "ICMP"`, `ip_len = 64`

---

## 9. Packet-Drop Investigation

**Root Cause of Earlier 4,744 Drops:** In the prior benchmark, **0 packets were dropped by `_packet_queue`** (`packets_dropped_queue_full = 0`). The benchmark intentionally fed `5,000` single-packet unique flows (`max_active_flows=500`) into `flow_queue_size=256` **without any `collect_batch()` consumer**, so `4,500` flows were capacity-evicted and `500` were flushed on `stop()`, saturating `_flow_queue` at `256` and dropping `4,744` excess **emitted flows** (`flows_dropped_queue_full = 4,744`).

**Code Improvement Implemented:** Added `packet_queue_high_water`, `flow_queue_high_water`, `packets_processed`, and `flows_capacity_evicted` diagnostics to `CollectorMetrics`, and batched worker processing (`_process_packet_burst`, up to 128 packets per lock cycle), raising burst throughput from `11,323 pkt/s` to `14,005 pkt/s` (`+23.7%`) in Scenario S2 while preserving bounded queue semantics.

---

## 10. Controlled Resource & Throughput Benchmarks

Measured with `tracemalloc` and `time.process_time()` on Python `3.14.5` (synthetic `ParsedPacket` streams):

| Scenario | Condition | Sent | Recv | Proc | Pkt Drop | Flow Emit | Flow Drop | Pkt Q HW | Flow Q HW | Throughput | CPU Time (% Wall) | Peak Mem | Active End |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **S1** Normal Paced (`q=10000/5000`) | Active consumer, paced | 5,000 | 5,000 | 5,000 | **0** | 500 | **0** | 100 | 500 | 17,453 pkt/s | 0.131s (45.6%) | 2,138.4 KB | 0 |
| **S2** Unpaced Burst (`q=1024/1024`) | Active consumer, 0ms sleep | 5,000 | 2,986 | 2,986 | 2,014 | 500 | 0 | 1,024 | 500 | 14,005 pkt/s | 0.103s (48.5%) | 2,086.4 KB | 0 |
| **S3** Flow-Queue Overload (`flow_q=256`) | **No consumer**, 5k unique flows | 5,000 | 5,000 | 5,000 | 0 | 256 | **4,744** | 3,975 | 256 | 17,420 pkt/s | 0.287s (100.0%) | 3,977.0 KB | 0 |
| **S4** Tiny Packet-Queue Overload (`pkt_q=64`) | Active consumer, 0ms sleep | 5,000 | 321 | 321 | 4,679 | 201 | 0 | 64 | 201 | 2,002 pkt/s | 0.053s (33.3%) | 791.3 KB | 0 |

---

## 11. Windows & Linux Setup Instructions (`NOT VERIFIED` on Target OS)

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

## 12. Remaining Limitations
1. **macOS Live Capture:** Requires Wireshark `ChmodBPF` or `sudo` for `/dev/bpf*` access (`NOT VERIFIED` live on wire).
2. **Windows & Linux Live Capture:** Tested via mocks only (`NOT VERIFIED` on real Windows/Linux hosts).
3. **Full Project `pytest -v` on macOS:** Blocked by missing system `libomp.dylib` (`brew install libomp`) required by `xgboost`.
4. **Kernel Ring Drops:** `ScapyCaptureBackend.get_stats()["packets_dropped"]` returns `None` when Scapy does not expose OS kernel ring drops.
