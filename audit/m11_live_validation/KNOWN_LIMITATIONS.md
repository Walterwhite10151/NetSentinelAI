# NETSENTINEL AI 2.0 — KNOWN LIMITATIONS & OPEN BLOCKERS (M11)

**Milestone:** M11 (`feature/martin-live-system-validation`, commit `9fa9b01e5295d01c11e191e72e08b3774aab3908`)  
**Classification Standard:** `VERIFIED`, `PARTIALLY VERIFIED`, `NOT VERIFIED`, `BLOCKED`  

---

## 1. Operational & Validation Limitations Observed in M11

| Area | Status | Details & Evidence |
| --- | --- | --- |
| **Interactive Live Browser Screenshots** | **NOT VERIFIED** | While all 6 Streamlit pages rendered cleanly in `DEMO` and `LIVE` modes under programmatic `streamlit.testing.v1.AppTest` (`tests/test_m11_live_integration.py`), the live Chromium browser verification subagent received `[BROWSER_USER_TAKEOVER]` while navigating `Device Behaviour`. Consequently, interactive browser screenshots were not captured and cannot be claimed. |
| **`PORT_SCAN` Attack Validation** | **NOT VERIFIED** | Zero genuine `PORT_SCAN`-labeled PCAP evaluation flows exist in the acquired CSE-CIC-IDS2018 subset. Six-class labels exist in the model contracts, but `PORT_SCAN` operational recall/precision remain unvalidated against real PCAP ground truth. |
| **CIC-IDS2017 Dataset Acquisition** | **BLOCKED** | Official CIC-IDS2017 archives remain unavailable locally/accessible in the environment; cross-dataset evaluation across CIC-IDS2017 PCAPs has not been performed. |
| **Unseen-Host Slowloris / DoS Generalization** | **PARTIALLY VERIFIED** | As established in M10, CSE-CIC-IDS2018 Slowloris evaluation covers limited attacker/victim topologies; strict unseen-host generalization and cold-start baseline adaptation on unseen HTTP-heavy enterprise hosts remain constrained. |
| **Single-Worker Burst Queue Saturation** | **PARTIALLY VERIFIED** | Under burst overload replay (`Thursday-22-02-2018_UCAP172.31.69.28.pcap`, `block=False`, `max_pending_batches=32`), inference hit ~`95.46%` single-core CPU and intentionally dropped `24` overflow batches (`1,508` flows) while surfacing `degraded_monitoring` telemetry. High-bandwidth gigabit links exceeding single-worker ML/SHAP throughput will trigger overflow drops rather than silent memory exhaustion. |
| **Unprivileged Live Packet Capture** | **BLOCKED (OS Policy Dependent)** | When Npcap runs with Admin-only capture enforcement (or inside a restricted sandbox), raw interface capture fails with OS permission denial (`OSError: ... "Admin-only Mode" must be allowed to make changes to your device`). Administrator elevation or non-admin Npcap permission is strictly required for `LIVE` capture; `DEMO` and offline replay remain unaffected. |

---

## 2. Explicit Scope Boundaries Maintained

1. **No Synthetic Substitution:** Synthetic `DEMO` streams and test fixtures are never counted as evidence of genuine attack detection or live capture.
2. **No Silent Default Mutation:** `candidate_003_cse2018_l3`, `candidate_004_cse2018_l3_dos`, and `candidate_005_cse2018_l3_cal` remain separately selectable; no default bundle or threshold policy was silently overwritten during M11.
3. **Honest Device Attribution:** MAC-derived device identities continue to be displayed as MAC-derived (never elevated to verified physical device ownership without explicit trusted mapping).
4. **No `main` Modification:** All M11 changes live strictly on `feature/martin-live-system-validation`.
