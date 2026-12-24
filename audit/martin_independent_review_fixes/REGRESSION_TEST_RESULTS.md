# Regression Test Results

**Execution Environment:**
- OS: Windows (`win32`)
- Python: `3.14.5` (`.venv\Scripts\python.exe`)
- Pytest: `9.2.0` (`anyio-4.16.0`, `scapy 2.8.0` installed in `.venv`)

---

## 1. Focused Suite (After Final Edit)

Command:
```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_audit_remediation_regression.py tests/test_network_collector.py tests/test_device_baseline.py tests/test_local_baseline.py tests/test_end_to_end_pipeline.py -v --tb=short
```
Result:
- **Collected:** `41`
- **Passed:** `41`
- **Failed:** `0`
- **Skipped:** `0`
- **Duration:** `10.93s`

New Priority 1 & Priority 2 scenarios covered in [test_audit_remediation_regression.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/tests/test_audit_remediation_regression.py):
- `test_p1_midstream_synack_and_reverse_first_flow_identity`:
  - Client `SYN` first (`verified_syn`)
  - Server `SYN+ACK` first (`verified_synack_reversed`, server `src_mac` kept separate from client `verified_mac`)
  - Mid-stream server `PSH+ACK` first without `SYN`/`SYN+ACK` (`unverified_midstream`, `verified_mac is None`, falls back to interface scope `eth0`)
  - Reverse non-`SYN` packet followed by later pure `SYN` (`verified_syn_reversed`)
  - Explicit `device_id` overriding mid-stream unverified packet (`configured`, `device:workstation-02`)
  - Inbound UDP server reply from public DNS (`verified_udp_server_reversed`) vs. ambiguous private P2P UDP (`unverified_stateless` -> `unverified_stateless_fallback`)
  - Explicit `local_macs` recovering client MAC on mid-stream local inbound flow (`verified_local_inbound`)
- `test_p2_protected_scopes_never_evicted_across_overflow_and_reopen`:
  - Warmed protected scope under transient flooding
  - Multiple protected scopes alongside unprotected victims
  - Protected scopes exceeding `max_tracked_scopes` (`capacity_pressure_active == True`, `evictions_deferred >= 1`)
  - All scopes protected across repeated eviction attempts
  - SQLite close/reopen persistence and post-unpin capacity recovery

---

## 2. Full Repository Test Suite (After Final Edit)

Command:
```powershell
.\.venv\Scripts\python.exe -m pytest -v --tb=short
```
Result:
- **Collected:** `108`
- **Passed:** `108`
- **Failed:** `0`
- **Skipped:** `0`
- **Duration:** `114.45s (0:01:54)`

---

## 3. Dependency & Schema Checks (After Final Edit)

- `.\.venv\Scripts\python.exe -m pip check` -> `No broken requirements found.` (exit code `0`)
- Canonical schema check (`detection.schema`) -> `SCHEMA_VERSION = "2.0.0"`, `len(CANONICAL_FEATURE_NAMES) = 28`, `CANONICAL_SCHEMA_HASH = "6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a"` (exit code `0`)

---

## 4. Verification Boundaries

- **Verified:** All 108 automated unit, synthetic-packet, baseline persistence, calibration, dataset-preparation, and end-to-end integration tests in the repository.
- **Not Verified:** Live network interface sniffing, real multi-device PCAP replay, and external CIC-IDS2017 / CSE-CIC-IDS2018 real dataset execution (data files absent locally).
