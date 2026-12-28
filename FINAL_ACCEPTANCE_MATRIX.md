# Final Release Acceptance Matrix — NetSentinel AI 2.0

| Requirement / Domain | Classification | Evidence & Scope Basis |
| :--- | :--- | :--- |
| **Core Architecture & Schema `2.0.0` L3 Parity** | **PASS (VERIFIED)** | 28-feature L3 contract enforced across collector, preparer, bundles, and runtime (`191 passed` in `pytest`). |
| **M16 False-Positive & Teardown Safety Guards** | **PASS (VERIFIED)** | Uncalibrated guard, OOD prob >= 0.70 override, RSC `>1514B` tag, ambiguous teardown guard (`tests/test_release_round1_engineering.py`, `c004` ambient `41 -> 19`). |
| **Adaptive Model Governance (`ModelSelectionPolicy`)** | **PASS (VERIFIED)** | Deterministic selection (`006` selected `91.32` / `91.82`), provenance/L3/calibration/RAM checks, manual override & baseline fallback preserved. |
| **Candidate `006` Training & Multi-Fold Calibration** | **PASS (VERIFIED)** | Strictly `train.npz`/`val.npz` (`cv=3` shuffled isotonic across all 4 slots), `0.000328` `test.npz` FPR, `0.998791` `botnet_host_29` F1, `0` ambient Wi-Fi `MALICIOUS`. |
| **Passive-Only Operation & Security Hardening** | **PASS (VERIFIED)** | Zero active probing/injection/blocking; SEC-04 identity isolation; SHA-256 tamper rejection; `NaN`/bounds rejection; clean secret/path scan; `pip check` clean. |
| **SQLite Persistence & Queue Reliability** | **PASS (VERIFIED)** | Restart incident/baseline retention verified; corrupt DB handle leak fixed & restore verified; overflow `degraded_monitoring` triggers & clears cleanly. |
| **Windows 11 Live Endpoint Capture & UI** | **PASS (VERIFIED)** | Real Wi-Fi passive capture (`3,362` pkts, `0` drops); `AppTest` (`11/11`) + live Chrome check on `http://localhost:8512` (`0` errors). |
| **Network Sensor Mode (`SPAN` / `TAP`)** | **PARTIALLY VERIFIED** | Software promiscuous open (`731` pkts), 802.1Q VLAN parsing, multi-MAC isolation & RSC tested locally; no physical switch SPAN port present. |
| **Linux Capture (`WSL2 Ubuntu`)** | **PARTIALLY VERIFIED / BLOCKED** | Native Linux `6.18.33.2` `/sys/class/net` & unprivileged `AF_PACKET` `PermissionError` verified; full Python ML/Scapy capture blocked by missing Linux `pip`/pkgs & non-root `CapEff=0`. |
| **macOS Capture Hardware Validation** | **BLOCKED** | No physical macOS host available; `PlatformAdapter("macos")` BPF/interface logic covered via unit tests only. |
| **`PORT_SCAN` Multiclass Detection** | **NOT VERIFIED** | `0` training/validation/test samples in available CSE-CIC-IDS2018 datasets; kept disabled & explicitly marked `NOT VERIFIED`. |
| **Unseen-Host `Slowloris` Generalization** | **NOT VERIFIED** | Single Slowloris host pair in CSE-CIC-IDS2018 PCAP (`90.61%` same-host recall verified; unseen host pairs remain `NOT VERIFIED`). |
