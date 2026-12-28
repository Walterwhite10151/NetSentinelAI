# NetSentinel AI 2.0

**Passive, Local-First Network Intrusion Detection System (Endpoint NIDS & Network Sensor NIDS)**

NetSentinel AI 2.0 combines passive packet capture (`Npcap` on Windows, `AF_PACKET`/`libpcap` on Linux, `BPF` on macOS), canonical L3 IP-total feature engineering (`Schema 2.0.0`), per-device isolated behavioural baselines in WAL SQLite, a calibrated 5-model hybrid detection suite, session-aware teardown correlation, and an interactive Streamlit SOC dashboard.

> **Strictly Passive Guarantee:** NetSentinel AI 2.0 performs zero active scanning, probing, packet injection, or automated firewall blocking. All alerts and recommended actions are advisory only.

---

## Key Features

- **Dual Deployment Modes:** Configure **Endpoint NIDS** (`local_nic`, non-promiscuous default) or **Network Sensor NIDS** (`span_mirror` / `network_tap`, promiscuous capture with 802.1Q VLAN parsing and explicit visibility warnings).
- **Canonical Schema `2.0.0` & L3 Parity:** 28 exact flow features (`l3_ip_total`) with genuine 60-second `src_unique_dst_ports_window` tracking across offline PCAP preparation and live collection.
- **Deterministic Adaptive Model Governance (`ModelSelectionPolicy`):** Auditable per-session bundle selection verifying SHA-256 checksums, `l3_ip_total` parity, estimator calibration, validation provenance, deployment topology, and host RAM budget — with manual override and safe `local-baseline-only` fallback.
- **Five-State Explainable Verdicts:** `NORMAL`, `MALICIOUS`, `UNUSUAL_BEHAVIOUR`, `UNKNOWN_OOD`, and `UNCERTAIN_REVIEW` (with SHAP explanations, uncalibrated-estimator guard, high-confidence OOD override gate, NIC RSC coalescing hints, ambiguous-parent teardown guard, and passive investigation guidance).
- **Isolated Device Baselines & Durable Persistence:** 4-tier device identity provenance (`VERIFIED`, `MAC_DERIVED`, `INTERFACE_FALLBACK`, `UNVERIFIED`), SEC-04 ownership protections, `NORMAL`-only Welford updates, corruption-tolerant SQLite incident persistence, and bounded-queue degradation telemetry.

---

## Quick Start

### Windows (PowerShell)

```powershell
.\scripts\install.ps1
$env:NETSENTINEL_MODELS_ROOT = "<PATH_TO_MODELS_V2>"
.venv\Scripts\python.exe scripts/start_netsentinel.py --mode live --deployment-mode endpoint --interface "Wi-Fi"
```

### Linux / macOS

```bash
chmod +x scripts/install.sh
./scripts/install.sh
export NETSENTINEL_MODELS_ROOT="<PATH_TO_MODELS_V2>"
.venv/bin/python scripts/start_netsentinel.py --mode live --deployment-mode network_sensor --topology span_mirror --interface "eth0"
```

### Offline Demonstration & Verification Tools

```bash
python scripts/demo_release_workflow.py
python scripts/verify_bundles.py --models-root <PATH_TO_MODELS_V2>
python scripts/manage_db.py verify --incident-db data/netsentinel_live_incidents.db --baseline-db data/netsentinel_live_baseline.db
```

---

## Verified Scope & Explicit Release Restrictions

- **Automated Test Suite:** `191 passed` (`pytest -q`), `pip check` clean, and live Streamlit UI verified across `Overview`, `Live Network Monitor`, and `Model Insights`.
- **Windows 11 Endpoint Capture:** `VERIFIED` (live Wi-Fi packet capture, flow processing, restart persistence).
- **Linux WSL2:** `PARTIALLY VERIFIED` (interface discovery and unprivileged `AF_PACKET` permission failure verified on WSL2 kernel `6.18.33.2`; full Scapy/ML capture in WSL2 blocked by missing Linux packages/`CAP_NET_RAW`).
- **macOS Physical Hardware:** `BLOCKED` (no physical macOS host available; adapter/BPF unit-tested only).
- **Physical Managed Switch SPAN Port:** `PARTIALLY VERIFIED` (promiscuous NIC open and multi-MAC 802.1Q/RSC replay verified locally; no physical switch mirror port available).
- **`PORT_SCAN` & Unseen-Host `Slowloris`:** `NOT VERIFIED` (`PORT_SCAN` has zero training/test support; CSE-CIC-IDS2018 Slowloris originates from a single host pair).

---

## Documentation Index

- [ARCHITECTURE.md](ARCHITECTURE.md) & [FINAL_ARCHITECTURE.md](FINAL_ARCHITECTURE.md) — Runtime pipeline, components, and frozen topology
- [INSTALLATION.md](INSTALLATION.md) — Windows, Linux, and macOS installation & capture setup
- [USER_GUIDE.md](USER_GUIDE.md) — CLI usage, SOC dashboard pages, and verdict interpretation
- [ADMINISTRATOR_GUIDE.md](ADMINISTRATOR_GUIDE.md) — Endpoint vs SPAN/TAP operation, configuration, SQLite lifecycle, troubleshooting
- [SECURITY.md](SECURITY.md) — Passive-only guarantees, SEC-04 identity protections, supply-chain and bounds safety
- [MODEL_CARD.md](MODEL_CARD.md) — Candidate `003`–`006` benchmarks across `test.npz`, held-out PCAPs, and ambient replay
- [DATASET_PROVENANCE.md](DATASET_PROVENANCE.md) — Official CSE-CIC-IDS2018 PCAP reconstruction and split counts
- [TESTING_AND_VALIDATION.md](TESTING_AND_VALIDATION.md) — Verified test suites, UI browser checks, and platform results
- [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) — Unverified attack classes, OS/SPAN boundaries, and RSC/cold-start notes
- [RELEASE_NOTES.md](RELEASE_NOTES.md) — NetSentinel AI `2.0.0` changelog and restricted scope summary
- [FINAL_PROJECT_COMPLETION_REPORT.md](FINAL_PROJECT_COMPLETION_REPORT.md) | [FINAL_ACCEPTANCE_MATRIX.md](FINAL_ACCEPTANCE_MATRIX.md) | [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)
