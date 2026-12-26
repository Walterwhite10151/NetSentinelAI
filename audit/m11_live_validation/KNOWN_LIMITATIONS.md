# NETSENTINEL AI 2.0 — KNOWN LIMITATIONS & OPEN BLOCKERS (M11)

**Milestone:** M11 (`feature/martin-live-system-validation`, final implementation commit `83ce9f82031ff47e3c5d8a2a90c47c8c1c979d73`)  
**Classification Standard:** `VERIFIED`, `PARTIALLY VERIFIED`, `NOT VERIFIED`, `BLOCKED`  

---

## 1. Operational & Validation Limitations Observed in M11

| Area | Status | Details & Evidence |
| --- | --- | --- |
| **Interactive Browser Verification of Model Insights Under `candidate_005`** | **PARTIALLY VERIFIED** | All six pages (**Overview**, **Live Network Monitor**, **Device Behaviour**, **Threat Detection**, **Incident History**, **Model Insights**) rendered interactively with zero tracebacks under `candidate_004_cse2018_l3_dos`, and switching to `candidate_005_cse2018_l3_cal` updated **Overview** cleanly (`2.0.0-cse2018-l3-cal-005`). Navigating back to **Model Insights** after that switch hit a `30s` Playwright `OP_TIMEOUT` (`final_step_253.png` shows the reloading Model Insights shell). Programmatic `DashboardDataService` + `ModelManager` + `AppTest` checks verified `003`/`004`/`005` in full. |
| **`PORT_SCAN` Attack Validation** | **NOT VERIFIED** | Zero genuine `PORT_SCAN`-labeled PCAP evaluation flows exist in the acquired CSE-CIC-IDS2018 subset. Six-class labels exist in the model contracts, but `PORT_SCAN` operational precision/recall remain unvalidated against real PCAP ground truth. |
| **CIC-IDS2017 Dataset Acquisition** | **BLOCKED** | Official CIC-IDS2017 archives remain unavailable locally/accessible in the environment; cross-dataset evaluation across CIC-IDS2017 PCAPs has not been performed. |
| **Unseen-Host Slowloris / DoS Generalization** | **PARTIALLY VERIFIED** | As established in M10, CSE-CIC-IDS2018 Slowloris evaluation covers limited attacker/victim topologies; strict unseen-host generalization and cold-start baseline adaptation on unseen HTTP-heavy enterprise hosts remain constrained. |
| **Single-Worker Burst Queue Saturation** | **PARTIALLY VERIFIED** | Under unpaced burst PCAP replay (`Thursday-22-02-2018_UCAP172.31.69.28.pcap`, `block=False`, `max_pending_batches=32`), single-worker ML + SHAP throughput dropped `23` overflow batches (`1,444` flows) intentionally while exposing `degraded_monitoring` telemetry rather than exhausting memory. High-rate traffic bursts exceeding single-worker capacity will drop overflow batches until recovered. |
| **Unprivileged Live Packet Capture** | **BLOCKED (OS Policy Dependent)** | When Npcap runs with Admin-only capture enforcement (or inside a restricted sandbox), raw interface capture fails with OS permission denial (`OSError: ... "Admin-only Mode" must be allowed to make changes to your device`). Administrator elevation or non-admin Npcap permission is required for `LIVE` capture; `DEMO` and offline PCAP replay remain unaffected. |

---

## 2. Explicit Scope Boundaries Maintained

1. **No Synthetic Substitution:** Synthetic `DEMO` streams and test fixtures are never counted as evidence of genuine attack detection or live capture.
2. **No Silent Default Mutation:** `candidate_003_cse2018_l3`, `candidate_004_cse2018_l3_dos`, and `candidate_005_cse2018_l3_cal` remain separately selectable; no default bundle or threshold policy was silently overwritten during M11.
3. **Honest Device Attribution:** MAC-derived device identities continue to be displayed as MAC-derived (never elevated to verified physical device ownership without explicit trusted mapping).
4. **No `main` Modification:** All M11 changes live strictly on `feature/martin-live-system-validation`.
