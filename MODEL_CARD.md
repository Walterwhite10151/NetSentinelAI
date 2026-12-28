# NetSentinel AI 2.0 Model Card

## Model Family & Purpose

NetSentinel AI 2.0 uses a hybrid 5-model detection ensemble paired with local device baselines and session-context teardown correlation to classify network flows passively (`NORMAL`, `MALICIOUS`, `UNUSUAL_BEHAVIOUR`, `UNKNOWN_OOD`, `UNCERTAIN_REVIEW`).

- **Canonical Feature Schema:** Version `2.0.0`, 28 ordered flow features (`l3_ip_total` IP-layer byte semantics), hash `6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`.
- **Training Provenance:** Genuine CSE-CIC-IDS2018 selective PCAP replay (`train=53,129`, `val=11,385`, `test=11,383`).
- **Artifacts Location:** Versioned bundles remain stored externally outside Git (`NETSENTINEL_MODELS_ROOT=<PATH_TO_MODELS_V2>`).

## Candidate Inventory & Calibration Summary

| Candidate | Version | Calibration Method & Folds | Attack Threshold | Adaptive Selection Status |
| :--- | :--- | :--- | ---: | :--- |
| `candidate_003_cse2018_l3` | `2.0.0-cse2018-l3-003` | `cv=3` across all 4 supervised slots (`isotonic`/`sigmoid`) | `0.30` | Legacy baseline model (`endpoint` #2) |
| `candidate_004_cse2018_l3_dos` | `2.0.0-cse2018-l3-dos-004` | `rf_binary`: **uncalibrated fallback**; others `cv=3` isotonic | `0.22` | Penalized by `ModelSelectionPolicy` & guarded at runtime |
| `candidate_005_cse2018_l3_cal` | `2.0.0-cse2018-l3-cal-005` | `rf_binary`: prefit isotonic; others `cv=3` isotonic | `0.35` | Eligible calibrated alternative (`endpoint` #3) |
| `candidate_006_cse2018_l3_cal` | `2.0.0-cse2018-l3-cal-006` | `cv=3` **shuffled** isotonic across **all 4 supervised slots** | `0.25` | **Recommended (`endpoint` #1 score `91.32`, `network_sensor` #1 score `91.82`)** |

## Comparative Validation Performance (Identical Inputs)

### 1. Untouched `test.npz` (`11,383` Flows: `8,338` Positive, `3,045` Benign)

| Candidate | Operational F1 | Operational Recall | Operational Precision | Operational FPR | FP (`NORMAL`) | Uncertain (`NORMAL`) | XGB Multiclass Macro F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `candidate_003` | 0.938553 | 0.885704 | 0.998108 | 0.004598 | 14 | 55 | 0.901789 |
| `candidate_004` | 0.965684 | 0.934876 | 0.998591 | 0.003612 | 11 | 103 | 0.955745 |
| `candidate_005` | 0.959651 | 0.922763 | 0.999610 | 0.000985 | 3 | 111 | 0.955745 |
| `candidate_006` | 0.958537 | 0.920485 | **0.999870** | **0.000328** | **1** | **12** | 0.933412 |

Per-class `candidate_006` XGBoost multiclass F1 on `test.npz`: `BOTNET` `0.998486` (`2,976`), `DOS_DDOS` `0.938653` (`5,320`), `WEB_ATTACK` `0.966667` (`30`), `BRUTE_FORCE` `0.857143` (`12`), `NORMAL` `0.906110` (`3,045`), `PORT_SCAN` **`0` support (`NOT VERIFIED`)**.

### 2. Held-Out PCAP Scenarios (`BOTNET .29`, Separated DoS, Web, Normal, Infiltration/OOD)

| Scenario (Flows) | Metric Highlights (`c003` vs `c004` vs `c005` vs `c006`) |
| :--- | :--- |
| **`normal_preattack_26a`** (`3,032` `NORMAL`) | FPs: `0` (`c003`), `2` (`c004`), `2` (`c005`), **`0` (`c006`)** · Clean `NORMAL`: `2,363` (`c006`, highest) · Uncertain: **`33` (`c006`, lowest)** |
| **`botnet_host_29`** (`29,801` `BOTNET`, `10,097` `NORMAL`, held-out host) | Operational F1: `0.99874` (`c003`), `0.997562` (`c004`), `0.998488` (`c005`), **`0.998791` (`c006`)** · `c006` FP=`2`, `NORMAL` FN=`18` |
| **`dos_15_02_separated` GoldenEye** (`40,558`) | `c003`: `33,212` TP (`F1=0.90042`) · `c004`/`c005`/`c006`: **`33,214` TP (`F1=0.90045`, `0` missed to `NORMAL`)** |
| **`dos_15_02_separated` Slowloris** (`14,580`, single host) | `c003`: `13.37%` recall (`F1=0.2359`) · `c004`: `91.40%` (`F1=0.9551`) · `c005`: `90.60%` (`F1=0.9507`) · `c006`: **`90.61%` (`F1=0.9507`)** |
| **`dos_15_02_separated` Normal** (`2,063`) | `c006` achieved highest clean `NORMAL` (`1,830`) & lowest benign `UNCERTAIN_REVIEW` (`10` vs `125`/`127` in `004`/`005`, `fp=5`) |
| **`web_attack_28`** (`414` `WEB`, `3,142` `NORMAL`) | `0` attacks missed to `NORMAL` across all 4; `c006` achieved lowest benign FPs (`4`) & lowest benign uncertain (`15`) |
| **`infiltration_ood_13`** (`50,497` `NORMAL`, `21` `Infilteration` OOD) | `c003`: `60` FPs (`10/21` OOD called `NORMAL`) · `c005`/`c006`: **`0` FPs**, `0/21` called `NORMAL`; `c006` cut benign uncertain from `197` -> **`8`** |
| **M16 `927`-Flow Ambient Wi-Fi Replay** (no ground-truth labels) | `MALICIOUS` alerts: `c004` Before=`41` -> After Round 1=`19` · `c005`=`6` · `c003`=`5` · **`c006`=`0` (`692` `NORMAL`, `62` `UNCERTAIN_REVIEW`)** |

## Calibration Method Discovery

During validation, chronologically ordered CSE-CIC-IDS2018 training data caused non-shuffled 3-fold `CalibratedClassifierCV` to distort Random Forest base probabilities (uncalibrated `"none"` beating unshuffled isotonic `0.00638` validation Brier). Introducing deterministic shuffled `StratifiedKFold(shuffle=True, random_state=42)` in [training/calibration.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20%26%20Researchs/Projects/NetSentinelAI/training/calibration.py) reduced validation Brier for RF calibration to **`0.00118`–`0.00133`** and produced full 4-slot CV calibration in `candidate_006` (`val xgb_binary Brier=0.001187, ECE=0.001716`).

## Restricted Coverage Statement

- `PORT_SCAN` has zero training/test support (`NOT VERIFIED`).
- Unseen-host `Slowloris` generalization is `NOT VERIFIED` (single victim/attacker host pair in available CSE-CIC-IDS2018 PCAPs).
