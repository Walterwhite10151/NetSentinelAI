# Protected-Scope Eviction & Capacity Pressure Correction (Priority 2)

## 1. Root Cause Fixed

In `LocalBaselineTracker._evict_if_over_capacity_locked()` ([local_baseline.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/detection/local_baseline.py)), the first SQLite victim-selection query excluded `protected_scopes`, but when fewer than `excess` unprotected rows existed, a second fallback `SELECT` query ran **without** excluding protected scopes. Under transient capacity pressure or small `max_tracked_scopes`, protected warmed/batch scopes could still be deleted.

---

## 2. Implemented Changes ([local_baseline.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/detection/local_baseline.py))

1. **Single Victim Query with Strict Exclusion:**
   - Removed the second unprotected fallback query completely.
   - Added SQLite table `protected_scopes (host_scope TEXT PRIMARY KEY, pinned_utc TEXT NOT NULL)` so protection persists across database reopens.
   - `_evict_if_over_capacity_locked()` builds `all_protected = sorted((protected_scopes or set()) | persisted_pinned)` and excludes `all_protected` from the only victim query.
2. **Deterministic Deferral & Capacity Telemetry:**
   - If `victims` returned by the single query contains fewer than `excess` rows, the remaining `deferred = excess - len(victims)` evictions are deferred cleanly rather than evicting any protected scope.
   - Added `evictions_performed`, `evictions_deferred`, `last_capacity_pressure_note`, `pin_scope()`, `unpin_scope()`, and `get_capacity_status()` reporting:
     - `tracked_scopes`, `max_tracked_scopes`, `pinned_scopes`
     - `capacity_pressure_active` (`tracked > max_tracked_scopes`)
     - `evictions_performed`, `evictions_deferred`, `note`
3. **Victim Preference & Transaction Safety:**
   - Unprotected transient scopes remain preferred for eviction (`observed_flows >= warmup_required_flows` ascending, `observed_flows` ascending, `last_seen_utc` ascending).
   - `update_batch_if_safe(..., protected_scopes=...)` merges caller-supplied `protected_scopes` with batch scopes inside the same SQLite transaction with rollback on error.
   - `reset_scope()` cleans up `protected_scopes` along with baseline tables for that scope.

---

## 3. Verification Status

- **Synthetic SQLite Overflow & Reopen Regression (`test_p2_protected_scopes_never_evicted_across_overflow_and_reopen`):**
  1. Single warmed protected scope under 5 transient flooding scopes (`max_tracked_scopes=3`): protected scope preserved; transient victims evicted.
  2. Multiple protected scopes with remaining unprotected victims: only unprotected victims removed.
  3. Protected scopes exceeding `max_tracked_scopes` (5 pinned scopes with cap `3`): zero protected scopes evicted; `capacity_pressure_active == True`; `evictions_deferred >= 1`; `Capacity pressure` note populated.
  4. All remaining scopes protected + repeated batch updates: `evictions_performed` stops incrementing while `evictions_deferred` records deferred attempts.
  5. Persistence across `close()` and reopen: `pinned_scopes == 5` retained; after `unpin_scope()` on 2 scopes and a subsequent update, those unpinned scopes are evicted and `capacity_pressure_active` returns to `False`.
- **Production Scale / Long-Horizon Telemetry Stress:** **Not verified** on real multi-day production traffic stores.
