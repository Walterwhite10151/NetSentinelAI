# NetSentinel AI 2.0 — M12 Pilot Acceptance Matrix

**Branch:** `feature/martin-controlled-local-pilot`  
**Evaluation Policy:** Every item is classified strictly using `PASS`, `PARTIAL`, `FAIL`, `BLOCKED`, or `NOT RUN`. Genuine live NIC capture runs are kept strictly separate from offline PCAP replay benchmarks and synthetic unit/integration tests.

---

## 1. Acceptance Matrix

| # | Pilot Criterion | Verification Method | Evidence Summary | Status |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **One-command Windows startup & preflight fail-closed checks** | CLI execution (`start_netsentinel.py`) + unit tests (`test_m12_preflight_*`) | `Wi-Fi` `--probe-privileges` exit `0`; `InvalidNIC_M12` exit `1`; occupied port, corrupt DB, and incompatible bundle abort cleanly without DEMO fallback. | **PASS** |
| 2 | **Explicit model profile switching (`003`, `004`, `005`, `baseline-only`)** | Manifest inspection + measured RAM load + baseline-only pipeline check | All 3 candidate bundles verify `compatible=True` (`schema_version=2.0.0`, `l3_ip_total`); default `004` untouched; explicit selection audited. | **PASS** |
| 3 | **Genuine live Wi-Fi capture lifecycle (`start` -> `running` -> `stop`)** | Interactive Streamlit LIVE run + `180.35s` sustained script run | `895` captured (`895` processed, `0` dropped), `170` flows, `24`–`26` persisted incidents, clean `stopped` transition in `10.53 ms`, `1` thread remaining. | **PASS** |
| 4 | **Continuous `30-minute` live monitoring soak** | Sustained real-time execution | Not executed during interactive M12 session constraints. | **NOT RUN** |
| 5 | **Continuous `1-hour` live monitoring soak** | Sustained real-time execution | Not executed during interactive M12 session constraints. | **NOT RUN** |
| 6 | **Offline PCAP burst throughput & queue overflow archival** | Genuine CSE-2018 PCAP (`3,556` flows, batch=`128`, `max_incidents=25`) | `14.057s` wall, `252.97 flows/sec`, `p50=451.11 ms`, `p95=606.25 ms`, `p99=642.15 ms`; `25` active + `14` archived JSONL (`94,750 B`), `0` eviction errors, `0` persistence errors. | **PASS** |
| 7 | **Multi-device baseline isolation, anti-poisoning & restart recovery** | Controlled multi-device test + `180.35s` Wi-Fi restart verification | `dev-alpha` / `dev-beta` / `mac_only` stay isolated; non-`NORMAL` flows never pollute baseline; `26` incidents & `2` device scopes reload cleanly after restart. | **PASS** |
| 8 | **Device identity honesty (MAC never promoted to verified)** | Unit regression tests + live UI `Device Behaviour` page | Dashboard reports `Verified Devices: 0`, `MAC-Derived: 2`, `Unverified / Iface: 1`; `default_device_id` & MAC never escalate trust. | **PASS** |
| 9 | **Explainable Incident Investigation UI & Filters** | `AppTest` + filter unit tests + live Chrome verification (`Incident History`) | Added `Verdict` & `Origin` filters, `Verdict`/`Origin`/`Model` columns, plain-language summary, SHAP feature attributions (`c.feature_name`/`c.shap_value`), and retention health panel. | **PASS** |
| 10 | **Non-destructive SQLite archive, backup, restore & integrity CLI** | `tests/test_m12_controlled_pilot.py` + `scripts/manage_db.py` CLI on live DBs | Archive-before-evict verified; refuses silent unarchived prune unless opt-in; backup + staging-validated atomic restore overwrites corrupt DB cleanly; `manage_db verify`/`backup` rc=`0`. | **PASS** |
| 11 | **Dashboard live browser end-to-end across all 6 pages** | Live Chrome subagent at `http://localhost:8511` | Pages 1–5 (`Overview`, `Live Network Monitor`, `Device Behaviour`, `Threat Detection`, `Incident History`) verified live with `hasTraceback: false`. Page 6 (`Model Insights` -> `005` switch) hit `BROWSER_HARNESS_OP_TIMEOUT` in M12 (previously verified in M11 + M11/M12 `AppTest`). | **PARTIAL** *(Page 6 M12 harness `BLOCKED`)* |
| 12 | **Passive-only enforcement (zero packet injection/scanning)** | Code audit + passive `ScapyCaptureBackend` inspection | No active probes, ARP spoofing, or outbound injection anywhere in capture, preflight, or detection paths. | **PASS** |
| 13 | **Real `PORT_SCAN` validation & CIC-IDS2017 real coverage** | Dataset inventory review | Zero genuine `PORT_SCAN` evaluation samples in available CSE-2018 subset; CIC-IDS2017 not re-acquired. | **BLOCKED** |
| 14 | **Clean full pytest suite, dependency health & code hygiene** | Post-final-edit test suite + `pip check` + `Select-String` | `171 passed, 1 warning in 251.45s`, `test_m12_controlled_pilot.py` `4/4` passed, `pip check` rc=`0`, `IMPORTS_OK`, `PORT_8511_OPEN=False`, `HYGIENE_HITS=0`. | **PASS** |

---

## 2. Explicit Evidence Separation (Do Not Conflate Sources)

| Evidence Tier | What It Proves | Exact Observed Dataset / Environment |
| :--- | :--- | :--- |
| **Live NIC (`Wi-Fi`) Passive Capture** | Real packet ingestion, Scapy/Npcap integration on Windows 11, live UI telemetry, real SQLite writes across restart, sustained `180.35s` stability (`895` pkts, `0` drops, `170` flows, peak `284.56 MB` WS). | Host `Wi-Fi` interface on Windows-11 (`10.0.26300`), `candidate_004_cse2018_l3_dos`. |
| **Genuine Offline PCAP Replay** | Burst ML inference throughput (`252.97 flows/sec`), tail latency (`p99=642.15 ms`), SQLite bounded-table eviction + JSONL archival (`3,556` flows, `14` archived records). | Held-out CSE-CIC-IDS2018 PCAP (`Thursday-22-02-2018_UCAP172.31.69.28.pcap`). |
| **Automated Pytest & Streamlit AppTest** | Preflight failure modes, multi-device baseline isolation, anti-poisoning, atomic DB restore over corrupt files, incident filter correctness, and UI component rendering (`171/171` passed). | Synthetic/reproducible fixtures in `tests/` (`test_m12_controlled_pilot.py` + full repo suite). |
