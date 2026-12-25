# NetSentinel AI 2.0 — M10 Generalization, Calibration & Cold-Start Completion Report

**Repository**: `Walterwhite10151/NetSentinelAI`  
**Base Branch / SHA**: `feature/martin-model-readiness` @ `90e356eaad3eec319b220ea01d000b9420062dfb`  
**M10 Branch**: `feature/martin-generalization-hardening`  
**Code & Tests Commit SHA**: `9fdabad3c70785b15009b589b78be7dd69cd7aef`  
**`main` Branch Status**: Untouched at `7095b0f71714832cfb02b795c801f24abb4d3158` (not modified or merged)  
**Experiment Evidence JSON**: `D:\NetSentinelDatasets\models\v2\m10_experiments_audit.json`  
**Versioned Calibrated Bundle Exported**: `D:\NetSentinelDatasets\models\v2\candidate_005_cse2018_l3_cal` (`2.0.0-cse2018-l3-cal-005`, manifest SHA-256 `071d599e896f0d78`; **`candidate_003` and `candidate_004` preserved untouched**)  
**Companion Reports**:
- [HOST_DISJOINT_VALIDATION.md](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/audit/m10_generalization/HOST_DISJOINT_VALIDATION.md)
- [CALIBRATION_REPORT.md](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/audit/m10_generalization/CALIBRATION_REPORT.md)
- [COLD_START_ANALYSIS.md](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/audit/m10_generalization/COLD_START_ANALYSIS.md)

---

## 1. Phase Status Summary

| Phase | Objective | Status | Key Outcome |
|---|---|---|---|
| **Phase 1** | Host-Disjoint Data Validation | **PARTIALLY VERIFIED** | Added `enforce_host_disjoint=True` & `summarize_split_host_overlap()` in `training/dataset_preparer.py`; verified 0-host-overlap on multi-victim `BOTNET + NORMAL` (`56,800 / 9,867 / 23,159`); unseen Slowloris host **BLOCKED** (single victim `172.31.69.25` & attacker `18.217.165.70` in CSE-CIC-IDS2018). |
| **Phase 2** | Binary Model Calibration | **VERIFIED** | Proved `c004` CV-based calibration raised ECE `0.0024 -> 0.0372`; implemented `fit_prefit_calibrated_classifier()` (`FrozenEstimator`); on validation-only `val_eval`, `rf_prefit_isotonic` achieved `Brier = 0.000397`, `ECE = 0.000507`. |
| **Phase 3** | Cold-Start Baseline Robustness | **VERIFIED** | Proved `89.9%` of `.13_part2` `UNUSUAL_BEHAVIOUR` (`44,806` flows) flagged a real ~20-minute internal subnet scan (and blocked baseline poisoning at `3,975` flows); fixed `pkt/s` min scale (`25.0`), focused-IP threshold, optional `stabilization_flows`, and `warming_up_devices` Overview KPIs. |
| **Phase 4** | Validation-Only Threshold Governance | **VERIFIED** | Swept thresholds strictly on `val_eval`; exported `candidate_005` (`thr=0.35`, `mc=0.39`); cut real-world FPs `2.9–3.7x` (`botnet_host_29` `26 -> 9`, `26a` `6 -> 2`, `v2/test` `11 -> 3`) while exposing recall trade-offs (`Web 94.4% -> 73.9%`, `Slowloris 59.0% -> 47.8%`). `ModelManager` default unchanged. |
| **Phase 5** | Regression & Safety Validation | **VERIFIED** | Zero baseline poisoning, zero false identity verification, passive-only intact, zero test leakage in calibration, session isolation verified across unrelated hosts. |
| **Phase 6** | Final Suite & Deliverables | **VERIFIED** | **`161 passed, 1 warning in 95.54s`**, `pip check` clean; all 4 M10 reports written and committed. |

---

## 2. Modified & Created Files (`feature/martin-generalization-hardening`)

- [training/dataset_preparer.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/training/dataset_preparer.py) — Added `enforce_host_disjoint`, `split_roles`, `host_groups`, `summarize_split_host_overlap()`, and `host_overlap_report` in manifests/reports.
- [training/calibration.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/training/calibration.py) — Added `fit_prefit_calibrated_classifier()` using `sklearn.frozen.FrozenEstimator` without refitting trees or touching test splits.
- [detection/local_baseline.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/detection/local_baseline.py) — Added `"pkt/s": 25.0` & `"B/s": 100.0` scale floors, tightened `unseen_dst_ip` focused-host condition (`len<=10` & `top_ip_share>=0.50`), and added `stabilization_flows` cold-start noise dampening.
- [dashboard/models.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/dashboard/models.py), [dashboard/service.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/dashboard/service.py), [dashboard/pages/overview.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/dashboard/pages/overview.py) — Exposed `warming_up_devices` and `ready_devices` cold-start visibility in Overview telemetry.
- [tests/test_m10_generalization.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/tests/test_m10_generalization.py) — 5 new M10 regression tests.

---

## 3. Executed Checks & Verification Commands

| Check | Exact Command | Outcome | Scope / Notes |
|---|---|---|---|
| **New M10 Tests** | `.\.venv\Scripts\pytest.exe tests/test_m10_generalization.py -q` | Exit `0`: **`5 passed in 3.21s`** | Host-disjoint check, frozen prefit calibration, multi-peer cold-start, stabilization + anti-poisoning, warmup UI & session isolation |
| **Full Suite & `pip check`** | `.\.venv\Scripts\pytest.exe -q; $ec=$LASTEXITCODE; .\.venv\Scripts\python.exe -m pip check` | Exit `0`: **`161 passed, 1 warning in 95.54s`**; `No broken requirements found.` | Executed after final code/test edit; single IsolationForest small-fixture `UserWarning` |
| **M10 Real Data Experiments** | `.\.venv\Scripts\python.exe "...\scratch\run_m10_experiments.py"` | Exit `0` (`11m31s`): wrote `m10_experiments_audit.json` & `candidate_005_cse2018_l3_cal` | Genuine CSE-CIC-IDS2018 PCAPs + `v2` splits |

---

## 4. Remaining Deployment Blockers

1. **`PORT_SCAN` still unvalidated (`support = 0`)** — **BLOCKED** by missing official labeled `PORT_SCAN` PCAPs.
2. **Unseen-host `Slowloris` validation unavailable** — **BLOCKED** by CSE-CIC-IDS2018 targeting only `172.31.69.25` from `18.217.165.70`.
3. **Privileged host NIC live capture & live Streamlit browser UI pass** — **NOT VERIFIED / BLOCKED** without Npcap/raw-socket privileges in this environment.
4. **No CIC-IDS2017 cross-dataset generalization** — **BLOCKED** by unavailable CIC-IDS2017 dataset files.
5. **Operating-point trade-off (`c004` vs `c005`)**: Calibration + higher threshold (`c005`, `0.35`) strongly reduces FPs (`2.9–3.7x`) while shifting ambiguous Web/Slowloris flows into `UNCERTAIN_REVIEW`; balanced intermediate validation threshold (`0.25`) or multi-host Slowloris data requires a dedicated retraining dataset before production sign-off.
