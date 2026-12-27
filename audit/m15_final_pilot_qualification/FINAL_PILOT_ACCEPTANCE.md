# NetSentinel AI 2.0 — Final Pilot Acceptance Classification (M15)

Evaluation uses the frozen M14 acceptance gates (`audit/m14_long_duration_reliability/PILOT_ACCEPTANCE_CRITERIA.md`) without relaxing or modifying criteria.

---

## 1. Hard Failure Criteria Assessment

| Criterion | Frozen Gate Definition | Measured M15 Evidence | Classification |
| :--- | :--- | :--- | :--- |
| **Extended Live Monitoring (`30m` & `60m` AC Soaks)** | Both `30m` (`1,800s`) and `60m` (`3,600s`) complete on AC power with `<= 1%` drops, bounded RAM, and clean restart. | **`30m`:** `1,800.85s` wall, `12,214` pkts (`0%` drops), `0` batch drops, peak WS `305.02 MB`, `PRAGMA quick_check: ok`.<br>**`60m`:** `3,601.97s` wall, `270,476` pkts (`0%` collector drops), `91/9,312` (`0.977% <= 1.0%`) burst flow drops with `degraded_monitoring=True`, peak WS `304.27 MB`, `PRAGMA quick_check: ok`. | **`PASS`** |
| **Packet & Flow Loss Integrity** | Under normal LAN rates, `0` drops; any overflow must surface `degraded_monitoring=True` (zero silent loss). | `0` collector packet drops across `326,717` total M15 live packets (`30m` + `60m` + `8m` + recovery); `60m` burst overflow (`5` batches) immediately surfaced `degraded_monitoring=True` and latched drop counters (`test_m14` / `test_m15`). | **`PASS`** |
| **Resource Consumption (`6.83 GB` Target Host)** | Pipeline process peak Working Set `<= 500 MB`, `0` unbounded thread leaks on shutdown (`1` main thread). | `30m` peak WS **`305.02 MB`** (end `271.58 MB`); `60m` peak WS **`304.27 MB`** (end `192.61 MB`); all clean shutdowns left `["MainThread"]` (`10.43–164.7 ms`). | **`PASS`** |
| **Recovery Behavior** | Mid-run capture errors transition to `CaptureState.ERROR` (never DEMO fallback), recover on `start_live_capture()`, and restart cleanly. | Verified via live `Wi-Fi` collector stop (`1,264` pkts -> `error` -> `running`, `+713` pkts), invalid bundle `baseline-only` fallback, `test_m14`, and `test_m15`. | **`PASS`** |
| **SQLite Persistence & Integrity** | `PRAGMA quick_check` passes (`ok=True`), backup/restore repairs corrupt DBs atomically, write failures never crash capture threads, no silent unarchived deletions. | Both `30m` (`238` incidents) and `60m` (`963` incidents / `3,307` occ) passed `manage_db.py verify`; live corrupt baseline & incident DBs restored cleanly and verified via restart + pytest. | **`PASS`** |
| **Normal-Traffic Confirmed `MALICIOUS` Ceiling** | Confirmed benign `MALICIOUS` alert rate **`< 1.0%`** on normal LAN traffic for recommended precision bundle. | Across `883` identical live flows (pre-warmup + `READY`): **`candidate_003` = `0.906%`** (`8/883` — **PASS overall**, though `1.060%` in warmed sub-window); **`candidate_005` = `1.359%`** (`12/883`, `2.00%` warmed — **FAIL**); default **`candidate_004` = `6.455%`** (and `2.56%` `30m` / `4.28%` `60m` — **FAIL**). | **`PASS` (`003` overall) / `FAIL` (`005` & `004`)** |
| **Passive-Only & Identity Honesty** | Zero active scanning/packet injection; MAC-derived IDs (`mac_derived`) and `default_device_id` never reported as verified physical devices. | Enforced architecturally across collector, preflight, baseline, and `classify_device_identity()`; verified devices = `0` across real live Wi-Fi sessions (`Wi-Fi` + `mac_derived`). | **`PASS`** |

---

## 2. Advisory Criteria & Restricted Taxonomies

| Criterion | Gate / Condition | Measured M15 Evidence | Classification |
| :--- | :--- | :--- | :--- |
| **Analyst Review (`UNCERTAIN_REVIEW`) Burden** | Expected `<= 15–25%` on modern encrypted LAN traffic. | `candidate_003` = **`10.42%`** (`9.36%` when `READY`, **PASS**); `candidate_005` = **`33.75%`** (**FAIL**); `candidate_004` = `14.77%` (`30m`), `13.11%` (`60m`), `29.67%` (`8m` burst). | **PASS (`003`) / ADVISORY FAIL (`005` & `004` burst)** |
| **`PORT_SCAN` Validation** | Independent genuine labeled live/PCAP test support. | `cicresearch.ca` DNS unreachable; absent from CSE-CIC-IDS2018 subset; `0` labeled real test support. | **`BLOCKED` / `NOT TESTED`** |
| **Unseen-Host `Slowloris` Validation** | Host-disjoint evaluation on independent target victim host. | `Thursday-15-02-2018` archive contains single victim (`172.31.69.25`). | **`BLOCKED` / `NOT TESTED`** |
| **Default Profile Governance** | Unmodified default `candidate_004` (`2.56%–6.46%` live `MALICIOUS`) requires explicit operator override. | Default intentionally preserved unchanged (`candidate_004_cse2018_l3_dos`); operators must specify `--model-profile` explicitly. | **ADVISORY RESTRICTION** |

---

## 3. Final Pilot Qualification Decision: **B — Ready with restrictions**

All M15 long-duration hardware/software durability, AC-soak (`30m` & `60m`), burst-visibility, SQLite recovery, and shutdown gates **PASS**. NetSentinel AI 2.0 is **ready for expanded controlled local pilot deployment WITH explicit operational restrictions**:
1. **Do not deploy unattended on unmodified default `candidate_004`** without accepting high false `MALICIOUS` burden (`2.56%–6.46%`); select **`--model-profile candidate_003_cse2018_l3`** for low-noise LAN triage (`0.906%` overall `MALICIOUS`, `10.42%` review, weaker offline DoS) or **`candidate_005_cse2018_l3_cal`** for DoS-sensitive pilot trials with dedicated analyst triage capacity (`1.36%` `MALICIOUS`, `33.75%` review).
2. **Require operator triage** on `UNCERTAIN_REVIEW`, `UNKNOWN_OOD`, and latched `degraded_monitoring` banners.
3. **Preserve documented dataset boundaries:** zero `PORT_SCAN` or unseen-host `Slowloris` detection claims.
