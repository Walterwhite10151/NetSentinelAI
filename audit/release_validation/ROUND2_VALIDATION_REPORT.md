# Round 2 Integrated Validation Report

Structured evidence archive: `audit/release_validation/FINAL_VALIDATION_EVIDENCE.json`

## 1. Cross-Platform & Environment Validation

| Platform | Verification Status | Measured Evidence & Exact Boundaries |
| :--- | :--- | :--- |
| **Windows 11** | **VERIFIED (Endpoint Live)** / **PARTIALLY VERIFIED (Sensor)** | `PlatformAdapter` discovered 10 NICs (`Wi-Fi`, `Ethernet`, etc.), verified Npcap `wpcap.dll`. Live 10s endpoint Wi-Fi capture collected `3,362` pkts (`0` drops), emitted `25` flows, tracked `1` baseline device, persisted `6` incidents across SQLite reopen. Sensor 3s promiscuous capture on `Wi-Fi` opened cleanly (`731` pkts, `0` errors); IEEE 802.1Q VLAN + >1514B RSC replay (`2` frames) parsed and isolated `mac:00:11:22:33:44:02` while withholding unverified midstream MAC promotion. No physical managed switch SPAN port present -> hardware SPAN port marked `PARTIALLY VERIFIED`. |
| **Linux (WSL2 Ubuntu)** | **PARTIALLY VERIFIED / BLOCKED on ML Capture** | Executed directly inside kernel `6.18.33.2-microsoft-standard-WSL2` (Python `3.14.4`, `uid=1000`, `CapEff=0000000000000000`). Verified `/sys/class/net` interface enumeration (`eth0`, `lo`) and genuine `AF_PACKET` raw socket `PermissionError` when unprivileged. Full Linux Scapy/ML capture in WSL2 blocked by missing `pip`/third-party Python packages and lack of non-interactive `sudo`/`CAP_NET_RAW`. |
| **macOS** | **BLOCKED (Physical Host Unavailable)** | No physical Apple hardware or macOS VM exists in the validation environment. `PlatformAdapter("macos")` BPF check logic is covered in unit tests (`tests/test_release_round1_engineering.py`) only. |

## 2. Multi-Candidate Model Comparison (`003` vs `004` vs `005` vs `006`)

- **Offline Held-Out `test.npz` (`11,383` flows):** `candidate_006_cse2018_l3_cal` achieved the lowest false-positive burden (`operational_fpr=0.000328`, `fp_resolved=1`, `uncertain_on_negative=12`) alongside `0.998486` BOTNET F1 and `0.938653` DoS F1.
- **Independent Real PCAP Scenarios:**
  - `normal_preattack_26a` (`3,032`): `c006` recorded `0` FPs, highest clean `NORMAL` (`2,363`), lowest benign uncertainty (`33`).
  - `botnet_host_29` (`39,898`, held-out host): `c006` led with `operational_f1=0.998791` (`29,731` TP, `fp=2`, `fn_normal=18`).
  - `dos_15_02_separated` (`57,201`, GoldenEye & Slowloris reported separately): `c006` matched `c004`/`c005` on GoldenEye (`33,214` TP, `F1=0.90045`), retained `90.61%` Slowloris recall (`F1=0.950739` vs `c003` `13.37%`), and cut benign uncertainty on the `2,063` Normal flows from `125`/`127` down to `10`.
  - `web_attack_28` (`3,556`): `0` attacks misclassified as `NORMAL` across all candidates; `c006` had lowest benign FPs (`4`).
  - `infiltration_ood_13` (`50,518`): `c006` had `0` FPs on `50,497` Normal flows, `0/21` OOD called `NORMAL`, and `8` benign uncertain flows (`197` in `c005`).
- **M16 `927`-Flow Ambient Wi-Fi Replay (no ground-truth labels asserted):** Round 1 guards cut `candidate_004` `MALICIOUS` escalations from `41` -> `19`; **`candidate_006`** emitted **`0` `MALICIOUS`**, **`692` `NORMAL`**, **`62` `UNCERTAIN_REVIEW`**.
- **Adaptive Selection Determinism (`AdaptiveModelSelector`):** Across 3 repeated runs per mode, deterministically selected `candidate_006_cse2018_l3_cal` for both `endpoint` (`score=91.32`) and `network_sensor` (`score=91.82`).

## 3. Reliability & Security Runtime Checks

- **Queue Overflow & Degraded State:** Submitting `12` batches against `max_pending_batches=2` accepted `3`, dropped `9`, flagged `degraded_monitoring=True`, and cleared cleanly upon `acknowledge_degraded_state()` after queue drain.
- **SQLite Corruption Recovery:** Corrupting `incident.db` flagged `persistence_degraded=True` cleanly, closed failed connection handles cleanly without `WinError 32` file locks, and restored cleanly from backup via `SQLiteIncidentStore.restore_database()`.
- **Supply-Chain & Schema Guards:** Tampered `rf_binary.joblib` raised `ModelIntegrityError` on SHA-256 mismatch; `NaN` and `src_unique_dst_ports_window=0` vectors rejected cleanly before inference.
