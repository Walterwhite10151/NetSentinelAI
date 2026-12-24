# SEC-02 Remediation — Bounded Batch Capacity Enforcement

**Files & Functions Modified:**
- [local_baseline.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/detection/local_baseline.py): `LocalBaselineTracker._evict_if_over_capacity_locked()`, `LocalBaselineTracker.update_batch_if_safe()`

## Behavior Changes
1. **Removed Unconditional `scope_cache.keys()` Auto-Protection:** `update_batch_if_safe()` no longer excludes every newly observed batch scope from eviction.
2. **Remaining-Slot Reservation:** Computes `unpinned_slots = max(0, self.max_tracked_scopes - len(all_protected_set))` and limits transient batch protection strictly to `active_candidates[-unpinned_slots:]` (zero transient slots kept when pinned scopes already equal or exceed `max_tracked_scopes`).
3. **Chunked Victim Cleanup (Non-Quadratic SQL):** `_evict_if_over_capacity_locked()` batch-deletes up to `excess` unprotected victims in SQL chunks of `200` across `baseline_feature_stats`, `device_anomaly_events`, `device_categorical_stats`, `device_warmup_samples`, `device_aliases`, and `baseline_scopes`, keeping transaction atomicity and rollback guarantees intact.

## Tests & Remaining Limitations
- **Regression Test (`test_sec02_batch_capacity_bypass_blocked_across_pinned_scenarios`):** Fails on `36112d5` (`assert 500 == 3`); passes on `max_tracked_scopes=3` with `0` pinned (`tracked=3`), `1` pinned (`tracked=3`), `5` pinned + repeated `500`-scope batches + sequential floods (`tracked=5`, `evictions_performed=1010`), and close/reopen.
- **Limitation:** When operators explicitly pin more scopes than `max_tracked_scopes`, pinned scopes remain intentionally protected above capacity until unpinned.
