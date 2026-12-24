# Resource, Capacity & Concurrency Stress Results

Executed against the remediated implementation after the final code edit on Windows `win32`, Python `3.14.5`, with `LocalBaselineTracker(min_warmup_flows=3, max_tracked_scopes=3)` and **5 pinned scopes**.

---

## 1. Sustained Sequential Flood (2,500 Unique Transient Scopes)
- `tracked_scopes`: **`5`** (strictly ONLY the 5 pinned scopes; 0 transient leakage)
- `pinned_scopes`: **`5`**
- `evictions_performed`: **`2,500`**
- `evictions_deferred`: **`2`** (0 cumulative inflation across 2,500 updates)
- `current_deferred_excess`: **`2`**
- Combined SQLite `.db + .db-wal` size: **`73,728` bytes** (`72.0 KB`)
- Peak Python heap traced (`tracemalloc`): **`108.5 KB`**
- Latency per `update_if_safe()`: **`2.683 ms` mean**, **`3.824 ms` p95**, **`21.219 ms` max**

---

## 2. Repeated 500-Scope Transient Batches (`3 x 500` = 1,500 Transient Scopes)
- `tracked_scopes`: **`5`** (down from `505` on `36112d5`!)
- `pinned_scopes`: **`5`**
- `evictions_performed`: **`1,500`** (all 500 unprotected scopes evicted in each batch)
- `evictions_deferred`: **`2`** (unchanged across all 3 repeated batches!)
- `current_deferred_excess`: **`2`**
- Combined SQLite `.db + .db-wal` size: **`983,040` bytes** (`960.0 KB` incl. WAL)
- Peak Python heap traced (`tracemalloc`): **`2,655.1 KB`**
- Elapsed time per 500-scope batch: **`[689.48, 610.58, 636.55] ms`**

---

## 3. Four-Thread Concurrent Workers (50 Mixed Operations Each)
- Workload: 4 threads concurrently running `pin_scope`, `update_batch_if_safe`, and `assess_flow`.
- Errors / SQLite lock failures: **`0`**
- `tracked_scopes`: **`5`**, `pinned_scopes`: **`5`**, `evictions_performed`: **`200`**, `evictions_deferred`: **`2`**
- Combined `.db + .db-wal` size: **`73,728` bytes** (`72.0 KB`)
- Per-iteration latency across workers: **`9.321 ms` mean**, **`14.681 ms` p95**
