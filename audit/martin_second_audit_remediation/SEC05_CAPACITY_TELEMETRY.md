# SEC-05 Remediation — Accurate Capacity-Pressure & Deferred-Eviction Telemetry

**Files & Functions Modified:**
- [local_baseline.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/detection/local_baseline.py): `LocalBaselineTracker.__init__()`, `pin_scope()`, `get_capacity_status()`, `_evict_if_over_capacity_locked()`, `update_batch_if_safe()`

## Behavior Changes
1. Distinguished **current capacity pressure** (`current_deferred_excess = max(0, tracked - max_tracked_scopes)`) from **cumulative deferred eviction events** (`evictions_deferred`).
2. `evictions_deferred` now increments ONLY by `min(unresolved_excess, new_protected_count)` when newly admitted protected scopes push `baseline_scopes` over `max_tracked_scopes` (or in `pin_scope()` when pinning an existing unpinned `baseline_scopes` row while already over capacity).
3. Steady-state updates on already-pinned scopes (`new_protected_count == 0`) add **`0`** to `evictions_deferred`.

## Tests & Remaining Limitations
- **Regression Test (`test_sec05_capacity_telemetry_no_inflation_on_pinned_updates`):** Fails on `36112d5` (`KeyError: 'current_deferred_excess'` / inflated `evictions_deferred`); passes after remediation with `50` consecutive normal updates to `dev:pinned-0` leaving `evictions_deferred` completely flat (`2 -> 2`).
- **Limitation:** `evictions_performed`, `evictions_deferred`, and `last_capacity_pressure_note` remain in-memory instance counters (not persisted across close/reopen), whereas `tracked_scopes`, `pinned_scopes`, `capacity_pressure_active`, and `current_deferred_excess` are queried dynamically from SQLite.
