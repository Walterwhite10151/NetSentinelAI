# Regression Test & Benchmark Verification Results

**Branch:** `feature/martin-baseline-audit-fixes`  
**Environment:** Windows (`win32`), Python `3.14.5`, `pytest 9.2.0`, `scapy 2.8.0`, `numpy 2.5.5`, `pandas 3.1.2`, `scikit-learn 1.10.0`, `xgboost 3.4.1`, `shap 0.54.1`, `pydantic 2.14.4`, `joblib 1.6.0`, `setuptools 84.2.1`.  
**`python -m pip check`:** Exit `0` — `No broken requirements found.`

---

## 1. Full Repository Pytest Suite (After Final Code Edit)

```powershell
.\.venv\Scripts\python.exe -m pytest -v --tb=short
```

- **Collected:** `106` items (`98` prior suite + `8` new remediation regression tests in [tests/test_audit_remediation_regression.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/tests/test_audit_remediation_regression.py))
- **Passed:** **`106`**
- **Failed:** `0`
- **Skipped:** `0`
- **Errors:** `0`
- **Execution Time:** `110.07s (0:01:50)`

### Suite Coverage Summary
- **New Audit Remediation Regressions (`tests/test_audit_remediation_regression.py`, 8 tests):**
  - `test_aud01_scapy_ethernet_mac_extraction_and_shared_interface_isolation` (uses real Scapy `Ether/IP/TCP`, `Ether/IPv6/UDP`, and raw `IP/UDP` packets) — **PASSED**
  - `test_aud02_dhcp_alias_reassignment_ambiguity_and_expiry` — **PASSED**
  - `test_aud06_sqlite_readonly_assess_flow_and_atomic_rollback` — **PASSED**
  - `test_aud07_aud09_eviction_protects_warmed_devices_and_normalizes_utc` — **PASSED**
  - `test_aud05_categorical_protocol_port_and_ip_novelty` — **PASSED**
  - `test_aud08_robust_warmup_rejects_first_and_last_outlier_spikes` — **PASSED**
  - `test_aud11_aud12_embargo_enforcement_and_train_only_standard_scaling` — **PASSED**
  - `test_aud14_aud15_decision_engine_patterns_and_simultaneous_gate3_drift` — **PASSED**
- **Existing Repository Tests (`98` tests across `21` modules including collector, baseline, decision engine, dataset prep, calibration, evaluation, model manager, SHAP explainability, and synthetic E2E):** All `98` **PASSED** without skipping or weakening assertions.

---

## 2. Benchmark Overhead Results (Synthetic Local Run)

- **Collector Scapy L2+L3+L4 Parsing + Bidirectional `FlowAggregator`:** `1,000` packets (`500` flows) in `0.6847s` → `1,460.4` packets/sec (`730.2` flows/sec).
- **Read-Only `LocalBaselineTracker.assess_flow` (numeric + categorical novelty check):** `500` flows in `0.1652s` → `0.330 ms/flow` (`3,026.6` flows/sec).
- **Batched `LocalBaselineTracker.update_batch_if_safe`:** `500` flows in `0.3198s` → `0.640 ms/flow`.

---

## 3. Verification Boundaries

- **Implemented:** Yes (Priorities 1–8).
- **Tested Synthetically:** Yes (`106/106` pytest tests, including constructed real `scapy` Ethernet/IPv4/IPv6 packets).
- **Verified Against Real Datasets:** **No — Still pending** (CIC-IDS2017 / CSE-CIC-IDS2018 / UNSW-NB15 CSVs absent).
- **Verified With Actual Live Captures / PCAP Replay:** **No — Still pending** (no live interface capture or real PCAP replay run).
