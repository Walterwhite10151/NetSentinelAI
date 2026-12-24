# SEC-08 Remediation — Dependent Alias Cleanup in `reset_scope()`

**Files & Functions Modified:**
- [local_baseline.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/detection/local_baseline.py): `LocalBaselineTracker.reset_scope()`

## Behavior Changes
1. Added `DELETE FROM device_aliases WHERE canonical_scope = ?` inside `LocalBaselineTracker.reset_scope()`'s atomic SQLite transaction alongside deletions across `baseline_feature_stats`, `device_anomaly_events`, `device_categorical_stats`, `device_warmup_samples`, `protected_scopes`, and `baseline_scopes`.
2. Normalized `clean_scope = host_scope.strip()` consistently so trailing whitespace cannot bypass cleanup.
3. All deletes occur inside one committed transaction with rollback on error, remaining idempotent across repeated `reset_scope()` calls while leaving unrelated scopes' aliases untouched.

## Tests & Remaining Limitations
- **Regression Test (`test_sec08_reset_scope_cleans_all_dependent_aliases`):** Fails on `36112d5` (`assert 3 == 0` orphaned aliases remaining in `device_aliases`); passes after remediation across all 7 SQLite tables, preserving `dev:beta` aliases, surviving double reset, and persisting cleanly across SQLite close/reopen.
- **Limitation:** Explicitly relies on synchronized SQLite transaction deletions across dependent tables (`PRAGMA foreign_keys` cascades are not enabled on existing pre-migration schemas).
