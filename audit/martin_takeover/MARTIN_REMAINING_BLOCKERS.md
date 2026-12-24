# MARTIN REMAINING BLOCKERS & MODEL LIMITATIONS

**Branch:** `feature/martin-ml-integration-fixes`  
**Status Note:** Code-level ML integration fixes, packaging, calibration guards, reproducible dataset preparation code, candidate configs, and per-device baseline enhancements are complete and verified on synthetic fixtures. **Real-world dataset validation and live network deployment remain blocked on missing external artifacts and known model limitations.**

---

## 1. Missing Runtime & Training Artifacts (External / Environment)

1. **Absent Real Datasets (CIC-IDS2017, CSE-CIC-IDS2018, UNSW-NB15):**
   - No raw CSV datasets or prepared `prepared/cic2017_v1/` archives exist in this workspace.
   - `ReproducibleDatasetPreparer` and `scripts/prepare_training_dataset.py` have been verified on deterministic synthetic CSV fixtures (`is_synthetic_fixture=True`), NOT on the full multi-day CIC-IDS2017 CSVs.
2. **Absent Pre-Trained Candidate Model Bundles (`models/v2/candidate_001..003`):**
   - Pre-trained artifacts reported by Ayush (`models/v2/candidate_001`, `candidate_002`, `candidate_003`) are git-ignored and not present locally, so binary weights and live reload checksums of Ayush's trained artifacts were not verified in this session.
3. **`scapy` Not Installed in `.venv`:**
   - `python -m pip check` reports: `netsentinel-ai 2.0.0 requires scapy, which is not installed.`
   - Live packet sniffing and PCAP replay via `scapy` require installing `scapy` (and OS capture driver such as Npcap on Windows) in target runtime environments.
   - Note: `setuptools` (`84.2.1`) was absent in `.venv` initially and was installed to support editable installation (`pip install --no-build-isolation --no-deps -e .`).

---

## 2. Known Model Limitations (Must Remain Visible)

Per the audited Ayush evaluation & optimization reports (and preserved without threshold gaming):

| Limitation / Risk | Reported / Audited Value | Operational Consequence |
|---|---|---|
| **CIC-IDS2017 `BOTNET` Test F1** | `0.0000` (all 200 test BOTNET flows predicted `NORMAL`) | Model cannot reliably detect temporal/day-shifted Botnet C2 patterns; device baseline & OOD/unusual-behaviour monitoring remain essential safety layers. |
| **External CSE-CIC-IDS2018 Generalization** | Binary `F1 = 0.1121`, `FPR = 24.06%` | Fixed global classifier exhibits severe cross-dataset false positive rate and poor generalization across network environments. |
| **Window Feature Shift (Feature 28)** | `src_unique_dst_ports_window` `PSI = 11.54` (`2017` vs `2018` / unsupported window mismatch) | Feature 28 distribution differs drastically across environments / extractors. |
| **Training vs Live Byte Semantics** | Training CSV = `l4_payload_only`; Live collector = `l3_ip_total` | Eight byte/length/rate features (`total_fwd_bytes`, `total_bwd_bytes`, `flow_bytes_per_sec`, `fwd_packet_len_mean`, `bwd_packet_len_mean`, `packet_len_min`, `packet_len_max`, `down_up_ratio`) carry systematic L3-header offset (+20–60B/pkt) between training and live capture. |
| **Live PCAP Replay Calibration** | `NOT VERIFIED` | No real PCAP replay calibration or live-interface false-positive benchmark has been executed against trained weights. |

---

## 3. Production Readiness Verdict

- **Code Integration Readiness (`feature/martin-ml-integration-fixes`):** **READY FOR REVIEW / INTEGRATION INTO `main`** (all 98 automated software tests pass, canonical schema unchanged, packaging fixed, calibration & device-baseline gaps resolved).
- **Live Production Model Readiness:** **NOT PRODUCTION-READY** until:
  1. Real multi-day CIC-IDS2017 (or harmonized `l3_ip_total` PCAP-replayed flows) are processed through `ReproducibleDatasetPreparer` and retrained/calibrated;
  2. Live PCAP replay calibration verifies `l3_ip_total` compatibility and false-positive rates; and
  3. Per-device `device_id` / `src_mac` identity population is wired into the collector adapter (`agent/`) for multi-device LAN capture deployments.
