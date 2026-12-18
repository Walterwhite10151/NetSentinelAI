# NETSENTINEL AI 2.0 — Independent Review Report: Vivek's Network Collector

**Reviewer:** Independent Technical Review (for Martin Patel, Project Lead & System Architect)  
**Repository:** `https://github.com/Walterwhite10151/NetSentinelAI`  
**Base Branch:** `main` (`4b57a2bd7777ddd23a6dbb330875ac3f6dca4d55`)  
**Feature Branch:** `feature/vivek-network-capture` (`c95a8971f42f5eb15c0b892e14d69ff2ea280a08`)  
**Review Date:** 2026-12-18  
**Review Environment:** Windows (`win32`), Python `3.14.5`, `pytest 9.2.0` (`.venv`)  
**Final Recommendation:** **APPROVED AFTER MINOR FIXES**

---

## 1. Executive Summary

Vivek Trivedi's contribution on `feature/vivek-network-capture` implements Layer 1 (Network Capture & Flow Aggregation) of NetSentinel AI 2.0 in `agent/`, accompanied by 16 unit/contract tests (`tests/test_network_collector.py`), a verification report (`VIVEK_COLLECTOR_TEST_REPORT.md`), dependency additions (`requirements.txt`), and a 9-line adjustment to Martin's detection integration test (`tests/test_detection_engine_integration.py`).

### Verification Status Overview

| Area | Status | Summary |
|---|---|---|
| Git History & Fast-Forward Mergeability | **VERIFIED** | 4 commits directly ahead of `origin/main` (`0` behind); zero merge conflicts. |
| `CollectorProtocol` & `RawNetworkFlow` Compliance | **VERIFIED** | Exact protocol signature match; all 27 `RawNetworkFlow` fields, types, units, and bounds conform to v2.0.0. |
| Passive Security & Memory Safety | **VERIFIED** | Strictly passive (`store=False`, `promiscuous=False` default), no packet injection/blocking, no L4 payload retention, bounded queues and LRU tables. |
| Full Pytest Suite (Windows `.venv`) | **VERIFIED** | `39 passed in 14.14s` (`0` failed, `0` skipped, `0` errors); `pip check` clean. |
| Windows Unprivileged NIC Discovery & Missing-Dep Error | **VERIFIED** | Discovered 54 interfaces via stdlib fallback; cleanly raised `CaptureDependencyError` with Npcap guidance when `scapy` is absent. |
| Live Wire Packet Capture (Win / Linux / macOS) | **UNVERIFIED** | Not executed on live traffic on any OS (`scapy` not installed in review `.venv`; Vivek's macOS host lacked BPF privileges). |

No critical or security-blocking defects were found. However, independent code review and empirical diagnostics uncovered **two concrete algorithmic/parity minor issues** (an O(P²) scan inside `WindowAggregator._evict_expired_ports` during large port scans, and missing idle-timeout splitting inside `FlowAggregator.process_packet` during offline PCAP replay) plus **cross-module ownership review** needed for commit `c95a897`. Addressing those minor items before merge is straightforward (~10–15 lines) and strongly recommended.

---

## 2. Commits Reviewed

All 4 commits between `origin/main` (`4b57a2b`) and `origin/feature/vivek-network-capture` (`c95a897`) were inspected directly via `git show`:

| Commit | Author & Date | Reported Description | Actual Verified Contents |
|---|---|---|---|
| `299e524` | `vivekktrivedi06-hue` (2026-12-17) | Network capture and flow aggregation | **Accurate.** Added `agent/__init__.py`, `agent/platform_adapter.py`, `agent/window_aggregator.py`, `agent/flow_aggregator.py`, `agent/network_collector.py`, `tests/test_network_collector.py`, initial `VIVEK_COLLECTOR_TEST_REPORT.md`, and `scapy>=2.5.0` (+ optional `psutil` comment) to `requirements.txt` (`+2,728` lines across 8 files). |
| `d585a1d` | `vivekktrivedi06-hue` (2026-12-17) | Performance improvements and verification | **Accurate.** Added burst processing (`_process_packet_burst`, batch size up to 128) and `CollectorMetrics` diagnostics (`packets_processed`, `packet_queue_high_water`, `flow_queue_high_water`, `flows_capacity_evicted`) in `agent/network_collector.py`, 3 metric assertions in `tests/test_network_collector.py`, and updated `VIVEK_COLLECTOR_TEST_REPORT.md`. |
| `42937cf` | `vivekktrivedi06-hue` (2026-12-18) | Updated collector test report | **Accurate.** Docs-only update to `VIVEK_COLLECTOR_TEST_REPORT.md` updating full-suite status to `39 passed in 2.25s` and refreshed benchmark numbers (`+32 / -50`). |
| `c95a897` | `vivekktrivedi06-hue` (2026-12-18) | Final integration-test fix (`Complete network monitoring collector and integration tests`) | **Partially imprecise message.** Only modifies `tests/test_detection_engine_integration.py` (`+9 / -2`): widens warmup slice from `normal_df.iloc[:18]` to `normal_df.iloc[:24]` and adds explicit assertions verifying warmup count `>= min_warmup_flows` and anti-poisoning behavior. Does not touch `agent/` or `tests/test_network_collector.py`. |

---

## 3. Files Changed

Diff against `origin/main` (`4b57a2b`): **9 files changed, 2,794 insertions(+), 2 deletions(-)**.

| Status | File | Lines (+/-) | Ownership Scope |
|---|---|---|---|
| Added | `agent/__init__.py` | `+65` | Vivek (Layer 1) |
| Added | `agent/platform_adapter.py` | `+753` | Vivek (Layer 1) |
| Added | `agent/window_aggregator.py` | `+184` | Vivek (Layer 1) |
| Added | `agent/flow_aggregator.py` | `+372` | Vivek (Layer 1) |
| Added | `agent/network_collector.py` | `+501` | Vivek (Layer 1) |
| Added | `tests/test_network_collector.py` | `+769` | Vivek (Layer 1 tests) |
| Added | `VIVEK_COLLECTOR_TEST_REPORT.md` | `+132` | Vivek (Verification report) |
| Modified | `requirements.txt` | `+9 / -0` | Shared dependencies |
| Modified | `tests/test_detection_engine_integration.py` | `+9 / -2` | **Martin's Layer 3 test suite** (requires Martin's review/approval) |

Zero files inside `detection/` or other team members' assigned modules (`preprocessing/`, `evaluation/`, `dashboard/`) were modified or duplicated.

---

## 4. Architecture & Contract Compatibility

Reviewed against `PROJECT_ARCHITECTURE.md`, `FEATURE_SCHEMA.md` (v2.0.0), `INTEGRATION_CONTRACT.md` (v2.0.0), `detection/schema.py`, `detection/contracts.py`, and `detection/detection_engine.py`.

### Verified Compliant
- **`CollectorProtocol` Compliance:** `NetworkCollector.collect_batch(self, max_flows: int = 100, timeout_sec: float = 5.0) -> list[RawNetworkFlow]` matches `detection/contracts.py` verbatim; `isinstance(collector, CollectorProtocol)` passes at runtime.
- **`RawNetworkFlow` Field Compatibility:** All 27 Pydantic fields (`flow_id`, timezone-aware UTC `timestamp_utc`, 5-tuple, `protocol` literal `"TCP"|"UDP"|"ICMP"|"OTHER"`, `interface_name`, `flow_duration_ms`, packet/byte counts, O(1) length & IAT means/population std devs, 5 TCP flag counts, and `src_unique_dst_ports_window` clamped to `[1, 65535]`) match `detection/contracts.py`.
- **Feature Definitions & Units:** Durations and IATs are in milliseconds (`ms`), capped at `86,400,000.0 ms` (24 hours); packet lengths use population standard deviation (`ddof=0`) via Welford's O(1) online algorithm (`OnlineStats`), returning `0.0` when `< 2` samples (`< 3` packets for `flow_iat_std_ms`).
- **Packet-Length Convention:** `parse_scapy_packet()` extracts IP-layer total length (`L3 + L4 + payload`), excluding L2 Ethernet headers (`IP.len` with `len(ip_layer)` fallback when `IP.len == 0` for IPv4 TSO/GSO; `40 + IPv6.plen` for IPv6), clamped to `[0, 65535]`.
- **Forward/Backward Flow Statistics:** Canonical order-independent 5-tuple key (`make_bidirectional_key`) groups both directions into one `FlowAccumulator`, preserving initiator orientation (`src -> dst` = forward, `dst -> src` = backward).
- **Destination-Port Window Aggregation (Feature 28):** Updated **only on forward TCP/UDP traffic** (`is_forward and packet.protocol in ("TCP", "UDP")`), preventing server responses to ephemeral client ports from falsely triggering `PORT_SCAN` signatures.
- **Missing-Value & Edge-Case Handling:** Single-packet flows yield `0.0` duration/IAT/std; non-TCP flows yield `0` for all TCP flag counts; malformed/NaN/negative/invalid-IP packets are rejected by `validate_parsed_packet()`.
- **Schema Version Compatibility:** Output `RawNetworkFlow` records map cleanly into the canonical 28-feature matrix validated by `validate_feature_matrix(..., check_bounds=True)` (`SCHEMA_VERSION = "2.0.0"`).

### Training/Serving Feature Mismatch & Edge-Case Findings
1. **Idle-Timeout Mismatch During Offline PCAP Replay (`agent/flow_aggregator.py:255-260`):**
   - `FEATURE_SCHEMA.md` §3.2 designates Vivek's collector/aggregator as the canonical pipeline for PCAP replay training data generation to maintain training/serving parity.
   - Currently, `FlowAggregator.process_packet()` splits long flows on `max_flow_duration_sec` (24h), **but does not split on `idle_timeout_sec` (60s) or `fin_timeout_sec` (2s)** before appending a new packet to an existing accumulator.
   - **Verified empirically:** Feeding two UDP packets on the same 5-tuple 300 seconds apart (`idle_timeout_sec=60.0`) without interleaving `flush_expired()` produced **1 merged flow** with `flow_duration_ms = 300,000.0 ms` instead of 2 distinct flows. In live capture, the background worker polls `_expire_flows_safely()` every `0.25s`, so live traffic splits at 60s whereas fast offline PCAP replay can merge reused 5-tuples across multi-minute gaps—creating a training/serving skew unless fixed inside `process_packet()`.
2. **Mid-Stream Capture Direction Ambiguity (Inherent Passive Limitation):**
   - If live capture begins mid-connection and the first observed packet is server-to-client, the server is treated as flow initiator (`is_forward=True`), inverting forward/backward features and recording the client's ephemeral port in the server's destination-port window. Documenting this limitation (or optionally adding a SYN/well-known-port heuristic later) is advisable.
3. **IPv6 TSO/GSO `plen == 0` Edge Case (`agent/platform_adapter.py:220`):**
   - IPv4 handles TSO offload (`ip.len == 0`) by falling back to `len(ip_layer)`. For IPv6, `if plen is not None and int(plen) >= 0: ip_len = 40 + int(plen)` skips the `len(ip_layer)` fallback when `plen == 0` on TSO-offloaded IPv6 frames.
4. **Packaging Metadata (`pyproject.toml`):**
   - `pyproject.toml` currently has `[tool.setuptools.packages.find] include = ["detection*"]` and does not list `scapy>=2.5.0`. Vivek appropriately avoided editing Martin's `pyproject.toml`, so Martin should update it post-merge if packaging `agent` as part of the installable wheel.

---

## 5. Security & Reliability Review

| Control / Property | Assessment | Evidence |
|---|---|---|
| Passive-Only Capture | **PASS** | Uses `scapy.all.AsyncSniffer` with `store=False` and `promiscuous=False` by default. Zero calls to `send`/`sendp`/`sr`/`sr1` or raw socket writes. |
| No Auto-Blocking / Network Modification | **PASS** | Zero firewall (`iptables`, `nft`, `netsh`, `pfctl`), routing, or NIC-mutation calls. The only subprocess invocation is read-only `["ifconfig", "-l"]` on macOS fallback with `shell=False` and `timeout=2.0`. |
| No Unnecessary Payload Retention | **PASS** | `ParsedPacket` extracts L3/L4 header fields only; never accesses or stores L4 `Raw` payload bytes. |
| Sensitive Data Storage & Hardcoded Secrets | **PASS** | No disk/DB persistence or outbound transmission of captured IPs/flows; zero hardcoded credentials or private endpoints. |
| Bounded Queues & Memory Management | **PASS** | `_packet_queue` (`maxsize=10,000`), `_flow_queue` (`maxsize=5,000`), `_active_flows` LRU (`max_active_flows=50,000`), `WindowAggregator` LRU (`max_tracked_sources=10,000`, `max_ports_per_source=65,535`), O(1) `FlowAccumulator`, `store=False`. |
| Permission & Dependency Handling | **PASS** | Unprivileged NIC discovery across OSes; `classify_capture_exception()` surfaces clear `CaptureDependencyError`, `CapturePermissionError`, `InterfaceNotFoundError`, and `CaptureBackendError` with OS-specific remedies. |
| Graceful Shutdown & Exception Handling | **PASS** | Idempotent `stop()`, drains remaining packets, optionally flushes active flows; failed `start()` cleans up worker thread and resets `_running` / `_resolved_interface`; `collect_batch()` does not auto-restart after explicit `stop()`. |
| Concurrency & Lock Discipline | **PASS (with minor notes)** | No AB-BA deadlock between `_state_lock` and `_agg_lock`. Minor notes: `start()` holds `_state_lock` during `worker.join(timeout=2.0)` on failure (`agent/network_collector.py:209`), and `_stopped_by_user` (`line 295`) / `_backend` (`line 347`) are read outside `_state_lock`. |

---

## 6. Test Results (Independently Verified on Windows `.venv`)

Tests were executed on Windows using the repository's existing `.venv` (`Python 3.14.5`, `pytest 9.2.0`), running Vivek's exact commit `c95a897` in an isolated read-only snapshot so `main` remained untouched.

### Dependency Health (`pip check`)
- Command: `.\.venv\Scripts\python.exe -m pip check`
- Result: **`No broken requirements found.`** (exit code `0`)
- Note: `scapy` is not yet installed in Martin's `.venv` (`main` did not require it prior to this PR), confirming that all 16 collector tests pass offline without requiring `scapy` or elevated privileges.

### Baseline `main` (`4b57a2b`)
- Command: `.\.venv\Scripts\python.exe -m pytest -v --durations=10`
- Result: **`23 passed, 0 failed, 0 skipped, 0 errors in 12.67s`**

### Feature Branch `feature/vivek-network-capture` (`c95a897`)
- Command: `.\.venv\Scripts\python.exe -m pytest -v --durations=10` (executed against `c95a897` snapshot)
- Result: **`39 passed, 0 failed, 0 skipped, 0 errors in 14.14s`**
  - `tests/test_network_collector.py`: **16/16 passed**
  - `tests/test_decision_engine.py`: **7/7 passed**
  - `tests/test_model_manager.py`: **5/5 passed**
  - `tests/test_schema_and_contracts.py`: **4/4 passed**
  - `tests/test_local_baseline.py`: **3/3 passed**
  - `tests/test_detection_engine_integration.py`: **2/2 passed**
  - `tests/test_explainability.py`: **2/2 passed**

#### Slowest 10 Durations (`c95a897`, Windows `.venv`)
1. `5.35s` setup `tests/test_detection_engine_integration.py::test_end_to_end_detection_pipeline_and_verdicts`
2. `2.66s` call `tests/test_model_manager.py::test_missing_class_training_and_bundle_roundtrip`
3. `1.58s` call `tests/test_detection_engine_integration.py::test_end_to_end_detection_pipeline_and_verdicts`
4. `0.99s` call `tests/test_model_manager.py::test_bundle_save_load_and_tamper_detection`
5. `0.61s` call `tests/test_network_collector.py::test_repeated_start_stop_flow_queue_overflow_and_error_cleanup`
6. `0.49s` call `tests/test_detection_engine_integration.py::test_invalid_row_quarantine_and_engine_modes`
7. `0.39s` call `tests/test_model_manager.py::test_bundle_integrity_missing_and_corrupted_artifacts`
8. `0.29s` call `tests/test_explainability.py::test_shap_explainer_for_malicious_and_normal_flows`
9. `0.18s` call `tests/test_network_collector.py::test_network_collector_protocol_conformance_and_graceful_shutdown`
10. `0.16s` call `tests/test_model_manager.py::test_model_manager_predictions_shapes_and_calibration`

### Additional Windows Host Verification
- `PlatformAdapter().list_interfaces()` (without `psutil` or `scapy`) discovered **54** Windows interfaces via stdlib `socket.if_nameindex()` and auto-selected `ethernet_0`.
- `NetworkCollector(CollectorConfig()).start()` without `scapy` installed cleanly raised `CaptureDependencyError` with Windows Npcap/Scapy guidance and rolled back state (`is_running=False`, `resolved_interface=None`, `capture_errors=1`).

---

## 7. Performance Observations

- **Burst Processing (`d585a1d`):** Worker batching (`_process_packet_burst`, up to 128 packets per lock acquisition) reduces `_agg_lock` and `_state_lock` contention meaningfully. Vivek's reported synthetic benchmarks (`17,551 pkt/s` paced with `0` drops, `~2.1 MB` peak memory) are plausible for normal multi-flow traffic where each source contacts a small number of ports. *(Note: Vivek's macOS `tracemalloc` benchmark numbers are **author-reported / not re-run identically on Windows**.)*
- **Verified Algorithmic Bottleneck Under Port Scans (`agent/window_aggregator.py:178`):**
  - `_evict_expired_ports()` is invoked on **every** `WindowAggregator.record()` call. After popping expired entries from the front of the `OrderedDict`, line 178 unconditionally runs `min(state.ports.values())` across **all** tracked ports for that source IP.
  - Because `min(state.ports.values())` is `O(P)` per packet, recording `P` unique destination ports from a port scanner scales quadratically as `O(P²)` instead of `O(1)` amortized.
  - **Independently measured on Windows (`.venv`):** Recording **5,000** unique ports for one `src_ip` took **933.6 ms** (~5,355 pkt/s), and a full 65,535-port scan would scale ~170× slower (potentially stalling the worker thread and causing `_packet_queue` drops during the exact `PORT_SCAN` attack Feature 28 is meant to detect).
  - **Fix:** Track a boolean `out_of_order: bool = False` on `_SourcePortWindow` (set `True` only when `now < state.latest_ts`), and only execute the `min()` / full scan when `state.out_of_order` is `True` (clearing it once cleaned).
- **Expiration Scan Cost:** `FlowAggregator.flush_expired()` iterates over all active flows every `0.25s`. At typical laptop loads (hundreds to low thousands of active flows) this is negligible; at `max_active_flows=50,000` it remains acceptable (~tens of ms/s) but is worth monitoring under stress.

---

## 8. Integration-Test Changes (`c95a897`)

Commit `c95a897` modified `tests/test_detection_engine_integration.py` (lines 45–54):
- Changed warmup batch from `normal_df.iloc[:18]` to `normal_df.iloc[:24]`.
- Added assertions verifying `sum(updated_baseline) >= baseline.min_warmup_flows` and confirming `UNCERTAIN_REVIEW` / `UNKNOWN_OOD` flows never update the baseline (`updated_baseline is False`).

### Independent Diagnosis (Verified)
Running a diagnostic against `main`'s trained models in `.venv` revealed:
- With `normal_df.iloc[:18]`: only **11/18** synthetic normal flows passed the anti-poisoning guard (`NORMAL: 11`, `UNCERTAIN_REVIEW: 6`, `UNKNOWN_OOD: 1`), which is **strictly less than `min_warmup_flows = 12`**! On Windows `main`, the test only passed because Step 2's single `flow-NORMAL` (index `24`) happened to push `observed_flows` from `11` to `12` before Step 3 checked `baseline_status == "READY"`. On macOS arm64 (minor numerical variance in tree/calibration scores), a 1-flow shift left `observed_flows == 11`, failing Step 3.
- With `normal_df.iloc[:24]`: **16/24** flows pass the guard (`NORMAL: 16`, `UNCERTAIN_REVIEW: 7`, `UNKNOWN_OOD: 1`), cleanly exceeding `min_warmup_flows = 12` during Step 1 while still keeping index `24` (`iloc[-1]`) held out for Step 2.

### Assessment
- **Technical quality:** Valid, non-suppressive improvement that strengthens the test's anti-poisoning assertions.
- **Process / Ownership:** Because `tests/test_detection_engine_integration.py` belongs to Martin's Layer 3 suite, Martin must explicitly approve keeping this change in the PR. Also, `VIVEK_COLLECTOR_TEST_REPORT.md` was last updated in `42937cf` and does not mention the `c95a897` change.

---

## 9. Live Capture Limitations (Explicitly Unverified Areas)

The following remain **UNVERIFIED** and must not be assumed working until tested on real target hosts with capture drivers and privileges:
1. **Windows Live Capture (Npcap):** Not verified live. Review `.venv` does not have `scapy` installed and Npcap live sniffing was not run. Additionally, when both `psutil` and `scapy` are absent, stdlib `socket.if_nameindex()` returns alias names (`ethernet_0`, etc.) without IP addresses or real link-up state (`is_up=True` hardcoded); real Windows deployments rely on `scapy`'s `get_windows_if_list()` (or optional `psutil`) for accurate NIC names and IP metadata.
2. **Linux Live Capture (`libpcap` / `AF_PACKET`):** Verified via mocks only; no live Linux run with `CAP_NET_RAW,CAP_NET_ADMIN` or `any` cooked-mode interface.
3. **macOS Live Capture (`/dev/bpf*`):** Unprivileged interface discovery verified by Vivek (19 NICs, `en0` selected, clean `CapturePermissionError`), but live packet reception on `en0` was not verified due to root-only BPF device permissions.
4. **OS Kernel Ring Drops:** `ScapyCaptureBackend.get_stats()["packets_dropped"]` always returns `None` because Scapy does not expose libpcap/Npcap kernel ring-buffer drop statistics.

---

## 10. Merge Conflicts & Integration Cleanliness

- **Ancestry check (`git merge-base --is-ancestor origin/main origin/feature/vivek-network-capture`):** Exit code `0` (`0` commits behind `origin/main`, `4` commits ahead).
- **Merge conflicts:** **None.** The branch is a pure fast-forward descendant of `origin/main`.
- **Duplicate files / conflicting contracts:** None. `agent/` is a net-new directory; `detection/` is completely untouched; `requirements.txt` only appends lines 14–21.
- **Existing `main` functionality:** All 23 baseline tests continue to pass without regression (`39/39` total).

---

## 11. Critical and Minor Issues

### Critical Issues (Merge Blockers)
- **None.**

### Minor Issues (Recommended Before Merge)
1. **`WindowAggregator._evict_expired_ports()` O(P²) Port-Scan Bottleneck (`agent/window_aggregator.py:178`):**
   - Unconditional `min(state.ports.values())` on every `record()` call degrades port-scan tracking to O(P²) (verified: `933.6 ms` for 5,000 unique ports). Gate the full scan behind a per-source `has_out_of_order` flag.
2. **`FlowAggregator.process_packet()` Missing Idle-Timeout Split (`agent/flow_aggregator.py:255-260`):**
   - Check `(packet.timestamp - acc.last_ts) >= self.idle_timeout_sec` (and `fin_first_ts` grace expiry) before appending a packet to an existing flow so offline PCAP replay matches live idle-timeout semantics (`FEATURE_SCHEMA.md` §3.2).
3. **Owner Sign-Off on Cross-Module Test Edit (`c95a897`, `tests/test_detection_engine_integration.py`):**
   - Martin should explicitly confirm acceptance of the warmup batch adjustment (`18 -> 24`) in Layer 3's integration test (change is technically sound).

### Minor Issues (Optional / Post-Merge Polish)
4. **Lock Hygiene in `NetworkCollector` (`agent/network_collector.py`):**
   - Release `_state_lock` before `worker.join(timeout=2.0)` in `start()`'s error-recovery block (`line 209`) to avoid a bounded 2-second wait if the worker tries to record an error under `_state_lock`.
   - Guard reads of `self._stopped_by_user` (`line 295`) and `self._backend` (`line 347`) with `_state_lock`.
5. **IPv6 TSO/GSO `plen == 0` Fallback (`agent/platform_adapter.py:220`):**
   - If `plen == 0` and `len(ip_layer) > 40`, fall back to `len(ip_layer)` (matching IPv4's TSO handling).
6. **Packaging Update (`pyproject.toml`):**
   - Add `"agent*"` to `[tool.setuptools.packages.find]` and `"scapy>=2.5.0"` to `dependencies` once merged so editable/wheel installs include `agent/`.
7. **Live Wire Verification Checklist:**
   - Schedule post-merge smoke tests with `scapy` + Npcap (Windows), `libpcap` + `setcap` (Linux), and `ChmodBPF`/`sudo` (macOS) before declaring live capture production-verified.

---

## 12. Final Recommendation

**Initial Review (`c95a897`):** `APPROVED AFTER MINOR FIXES`  
**Post-Fix Status (`review/vivek-network-capture-fixes`):** **`APPROVED FOR MERGE`** *(pending Martin's diff review, explicit approval of `c95a897`'s integration-test change, and merge/push authorization)*

Vivek's Layer 1 network collector is cleanly architected, strictly passive, contract-compliant (`CollectorProtocol`, `RawNetworkFlow`, `FEATURE_SCHEMA.md` v2.0.0), well-tested, and conflict-free against `main`.

---

## 13. Addendum — Post-Review Minor Fixes (`review/vivek-network-capture-fixes`)

Following Martin's authorization, a separate local review branch `review/vivek-network-capture-fixes` was created from `origin/feature/vivek-network-capture` (`c95a897`) without modifying `main` or Vivek's remote branch. The following surgical fixes and regression tests were implemented and verified:

1. **`agent/window_aggregator.py` — O(1) Monotonic Port-Scan Path:**
   - Added `has_out_of_order` tracking to `_SourcePortWindow` so `_evict_expired_ports()` only performs a linear sweep when out-of-order timestamps have been recorded, recovering back to monotonic O(1) mode once out-of-order entries expire.
   - **Verified speedup (Windows `.venv`):** 5,000 unique ports improved from **`933.6 ms`** → **`23.76 ms`** (**39.3× faster**); full 65,535-port scan completes in **`269.72 ms`**.
2. **`agent/flow_aggregator.py` — Idle & FIN-Grace Split in `process_packet()`:**
   - Enforces `idle_timeout_sec` and `fin_timeout_sec` alongside `max_flow_duration_sec` before appending a packet to an existing flow accumulator, ensuring offline PCAP replay matches live-capture expiration semantics (`FEATURE_SCHEMA.md` §3.2).
3. **`agent/network_collector.py` — Lock Hygiene:**
   - Releases `_state_lock` prior to `worker.join(timeout=2.0)` on startup failure rollback; guards `_stopped_by_user` and `_backend` reads under `_state_lock`.
4. **`agent/platform_adapter.py` — IPv6 TSO/GSO `plen == 0` Fallback:**
   - Falls back to `len(ip_layer)` (clamped to `65,535`) when IPv6 `plen == 0` and `len(ip_layer) > 40`, matching IPv4 TSO handling.
5. **`tests/test_network_collector.py` — Regression Tests (+3 tests):**
   - `test_window_aggregator_port_scan_o1_and_out_of_order_recovery`
   - `test_flow_aggregator_splits_idle_and_fin_gaps_without_manual_flush`
   - `test_ipv6_tso_zero_plen_fallback_and_clamping`

### Post-Fix Verification (`VERIFIED`)
- `.\.venv\Scripts\python.exe -m pip check`: **`No broken requirements found.`**
- `.\.venv\Scripts\python.exe -m pytest -v --durations=10`: **`42 passed, 0 failed, 0 skipped, 0 errors in 15.04s`** (`19` collector tests + `23` core tests).
- Live wire packet capture (Windows Npcap / Linux `libpcap` / macOS BPF) remains **UNVERIFIED** pending host capture-driver testing.

