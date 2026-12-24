# Regression & Full Verification Test Results

**Environment:** Windows (`win32`), Python `3.14.5` (`.venv\Scripts\python.exe`), Pytest `9.2.0` (`anyio-4.16.0`, `scapy 2.8.0`).

---

## 1. Pre-Fix Reproduction Against Starting Commit `36112d5c67ebce184abcc23a2dd05425d2be0039`

Command run against isolated `git archive` extract of `36112d5` with the new `test_sec01..sec08` tests:
```powershell
.\.venv\Scripts\python.exe -m pytest <temp_36112d5>\tests\test_audit_remediation_regression.py -k "test_sec0" -v --tb=line
```
Result: **`8 failed, 10 deselected in 2.23s`**

| Regression Test | Observed Failure on `36112d5` | Remediated Result |
|---|---|---|
| `test_sec01_reverse_first_orientation_window_and_downstream_baseline` | `AssertionError: assert '93.184.216.34' == '192.168.1.10'` | **PASSED** |
| `test_sec02_batch_capacity_bypass_blocked_across_pinned_scenarios` | `AssertionError: assert 500 == 3` | **PASSED** |
| `test_sec03_mac_normalization_across_collector_and_aggregator` | `AssertionError: assert ('AA-BB-CC-DD-EE-01',) == ('aa:bb:cc:dd:ee:01',)` | **PASSED** |
| `test_sec04_configured_device_identity_vs_verified_mac` | `AssertionError: assert '00:11:22:33:44:55' is None` | **PASSED** |
| `test_sec05_capacity_telemetry_no_inflation_on_pinned_updates` | `KeyError: 'current_deferred_excess'` | **PASSED** |
| `test_sec06_simultaneous_tcp_syn_and_retransmissions` | `AssertionError: assert 'verified_syn_reversed' == 'ambiguous_simultaneous_syn'` | **PASSED** |
| `test_sec07_udp_stateless_identity_and_unsolicited_inbound` | `AssertionError: assert 'verified_udp_server_reversed' == 'unverified_stateless'` | **PASSED** |
| `test_sec08_reset_scope_cleans_all_dependent_aliases` | `AssertionError: assert 3 == 0` | **PASSED** |

---

## 2. Post-Remediation Suites (After Final Edit)

- **Focused Flow Aggregation, Baseline & Regression Suite (`tests/test_audit_remediation_regression.py tests/test_network_collector.py tests/test_device_baseline.py tests/test_local_baseline.py tests/test_end_to_end_pipeline.py`):** **`49 passed in 11.98s`** (`0` failed, `0` skipped) *(prior to final unused-variable removal, followed by full suite below)*.
- **Full Repository Suite (`.\.venv\Scripts\python.exe -m pytest -v --tb=short`):** **`116 passed in 113.94s (0:01:53)`** (`0` failed, `0` skipped) — executed AFTER the final edit.
- **`.\.venv\Scripts\python.exe -m pip check`:** `No broken requirements found.` (exit code `0`).
- **Canonical Schema Verification:** `SCHEMA_VERSION = "2.0.0"`, `28` canonical features, `CANONICAL_SCHEMA_HASH = "6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a"`, 6 canonical classes `('NORMAL', 'DOS_DDOS', 'PORT_SCAN', 'BRUTE_FORCE', 'BOTNET', 'WEB_ATTACK')`.
