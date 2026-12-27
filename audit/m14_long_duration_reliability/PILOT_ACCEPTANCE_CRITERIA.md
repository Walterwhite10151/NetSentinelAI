# NetSentinel AI 2.0 — Explicit Pilot Acceptance Criteria (M14)

Acceptance gates are strictly separated into **Hard Failures** (block pilot readiness if violated) and **Advisory Warnings** (documented tuning/operational notices permitted under controlled human triage).

---

## 1. Hard Failure Criteria vs. Current Measured Evidence

| Domain | Hard Pass Gate | Current Measured Status | Verdict |
| :--- | :--- | :--- | :--- |
| **Extended Live Monitoring (`30m` & `60m` AC Soaks)** | Both `30m` (`1,800s`) and `60m` (`3,600s`) complete on AC power with `<= 1%` drops, bounded RAM, and clean restart. | **`BLOCKED`** (`PowerOnline=False`, `31%` battery, DC sleep `45m`); shortest sustained verified live runs: `180.44s` (`5,040` pkts, `0` drops) and M13 `300.01s` (`24,122` pkts, `0` drops). | **NOT MET *(Blocked on AC run)*** |
| **Packet & Flow Loss Integrity** | Under normal LAN rates, `packets_dropped_queue_full == 0` and `batches_dropped_queue_full == 0`; any overflow must surface `degraded_monitoring=True` (zero silent loss). | `0` drops across `5,040` M14 pkts and `24,122` M13 pkts; bounded overflow explicitly surfaces `degraded_monitoring=True` and retains cumulative counters. | **PASS** |
| **Resource Consumption (`6.83 GB` Target Host)** | Pipeline process peak Working Set `<= 500 MB`, `0` unbounded thread leaks on shutdown (`1` main thread). | `304.77 MB` peak WS (`300s` live), `346.03 MB` peak WS (`3,556`-flow PCAP stress); shutdown leaves `["MainThread"]` (`10.5–13.3 ms`). | **PASS** |
| **Recovery Behavior** | Mid-run capture errors transition to `CaptureState.ERROR` (never DEMO fallback), recover on `start_live_capture()`, and restart cleanly. | Verified via `test_m14_capture_interruption_recovery_and_dashboard_restart` and live Wi-Fi reload runs (`0` crashes). | **PASS** |
| **SQLite Persistence & Integrity** | `PRAGMA quick_check` passes (`ok=True`), backup/restore repairs corrupt `.db` atomically, write failures never crash capture threads, no silent unarchived deletions. | Verified across `test_m14_sqlite_write_failure_survival_and_incident_recovery`, `test_m12_sqlite_*`, and live `manage_db.py verify/backup`. | **PASS** |
| **Normal-Traffic Confirmed False-Positive Rate** | Hard ceiling: confirmed benign `MALICIOUS` rate `< 1.0%` on normal LAN traffic for recommended precision bundle. | On identical `223` live flows: **`candidate_003` (`0.00%`)** & **`candidate_005` (`0.45%`)** satisfy `< 1.0%`; default **`candidate_004` (`3.14%`) exceeds** `< 1.0%` ceiling. | **PASS (`003` & `005`) / FAIL (`004` on FP precision)** |
| **Passive-Only & Identity Honesty** | Zero active scanning/packet injection; MAC-derived IDs (`mac_derived`) and `default_device_id` never reported as verified physical devices. | Enforced architecturally across collector, preflight, baseline, and `classify_device_identity()`. | **PASS** |

---

## 2. Advisory Warnings (Permitted Under Controlled Analyst-in-the-Loop Operations)

| Domain | Advisory Threshold / Condition | Current Observation | Status |
| :--- | :--- | :--- | :--- |
| **Analyst Review (`UNCERTAIN_REVIEW`) Burden** | Expected `<= 15–25%` on modern encrypted IPv6/TLS LAN traffic during baseline warm-up (`< 200` `NORMAL` flows/scope). | `candidate_003`: `13.00%` (`29/223`); `candidate_005`: `24.22%` (`54/223`); `candidate_004`: `22.42%` (`50/223`). Elevates review queue until `Wi-Fi` / MAC scopes complete `200`-flow warm-up and domain thresholds are tuned cleanly. | **ADVISORY WARNING** |
| **Unvalidated Attack Taxonomies (`PORT_SCAN` / Unseen Slowloris)** | Cannot claim real-traffic F1 or deployment guarantee where test support is zero. | `PORT_SCAN` remains `BLOCKED` (`cicresearch.ca` unreachable, absent in CSE-2018); unseen-victim Slowloris remains `BLOCKED`. | **ADVISORY / RESTRICTION** |
| **Runtime Bundle Selection Trade-off** | Operators using current default `candidate_004` face elevated false `MALICIOUS` warnings (`3.14%`); `candidate_003` (`0.00%` FP) or `candidate_005` (`0.45%` FP) should be selected explicitly per pilot focus. | Preserved default (`004`) unchanged per governance rule; documented explicit `--model-profile` guidance. | **ADVISORY WARNING** |
