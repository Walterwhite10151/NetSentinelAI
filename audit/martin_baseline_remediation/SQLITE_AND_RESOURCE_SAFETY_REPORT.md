# SQLite Transaction Safety, Eviction & Resource Safety Report (`AUD-06`, `AUD-07`, `AUD-09`)

**Modified Module:** `detection/local_baseline.py`

---

## 1. Fixes Implemented

1. **Strictly Read-Only Assessment & Atomic Rollback (`AUD-06`):**
   - Replaced uncommitted `DELETE` inside `assess_flow()` with read-only `SELECT COUNT(*) ... WHERE event_utc >= cutoff_iso`.
   - When `assess_flow()` emits no drift (or `record_drift_event=False`), zero SQLite writes occur (`_conn.in_transaction` remains `False`).
   - Wrapped all write methods (`_init_schema`, `register_device_alias`, `rebind_device_ip`, `expire_stale_aliases`, `record_anomaly_observation`, `update_batch_if_safe`, `reset_scope`) in atomic `try / commit / except: rollback(); raise` blocks.
2. **Transient-First Eviction Protecting Established Baselines (`AUD-07`):**
   - Updated `_evict_if_over_capacity_locked(protected_scopes=...)` to exclude current-transaction scopes from immediate eviction first, and order eviction victims by:
     1. Un-warmed transient scopes (`observed_flows < warmup_required_flows`) strictly before warmed baselines;
     2. Lowest `observed_flows`;
     3. Oldest `last_seen_utc`.
   - Eviction cleans `baseline_feature_stats`, `device_anomaly_events`, `device_categorical_stats`, `device_warmup_samples`, `device_aliases`, and `baseline_scopes` together to guarantee zero cross-device contamination.
3. **UTC Normalization (`AUD-09`):**
   - Added `_ensure_utc()` handling `None`, naive `datetime`, offset-aware `datetime`, epoch seconds, and ISO strings (`Z` / offset) consistently to `+00:00` UTC.

---

## 2. Measured Overhead & Benchmark (`task-720`, Local Disk SQLite)

Test setup: Python `3.14.5`, synthetic Scapy `Ether/IP/TCP` (`1,000` packets = `500` bidirectional flows) & on-disk SQLite `LocalBaselineTracker` in temporary directory:
- **Scapy L2+L3+L4 parsing + `FlowAggregator`:** `1,000` packets (`500` flows) in `0.6847s` → **`1,460.4` packets/sec (`730.2` flows/sec)**.
- **`LocalBaselineTracker.assess_flow` (read-only + categorical check, `500` flows):** `0.1652s` → **`0.330 ms/flow` (`3,026.6` assessments/sec)**.
- **`LocalBaselineTracker.update_batch_if_safe` (`500` batched updates + categorical counts):** `0.3198s` → **`0.640 ms/flow` (~`1,563` updates/sec)**.

---

## 3. Verification & Boundaries

- **Implemented & Tested Synthetically:** Yes (`test_aud06_sqlite_readonly_assess_flow_and_atomic_rollback`, `test_aud07_aud09_eviction_protects_warmed_devices_and_normalizes_utc`, plus benchmark above).
- **Real Datasets / Live Captures:** **Still pending**.
