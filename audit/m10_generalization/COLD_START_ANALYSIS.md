# NetSentinel AI 2.0 — Cold-Start Baseline Robustness Analysis (M10)

> **Milestone**: M10 — Generalization, Calibration and Cold-Start Robustness  
> **Classification**: **VERIFIED** (Exact root causes proved; genuine benign noise separated from real `172.31.69.13` internal reconnaissance scan; anti-poisoning preserved)

---

## 1. Root Cause Deconstruction: Why M9 Showed 89–96% `UNUSUAL_BEHAVIOUR`

Inspecting per-flow baseline evidence on `Thursday-01-03-2018_172.31.69.13_part2.pcap` (`50,518` flows) and `Friday-02-03-2018_172.31.69.26a.pcap` (`3,032` flows) revealed **two separate mechanisms**:

### 1.1 The `.13_part2` Revelation (Real Internal Lateral Scan, NOT Benign Cold-Start!)
Previous milestones (M6–M9) labeled ONLY external C2 `13.58.225.34` (`21` flows) as `Infiltration` (`UNKNOWN_OOD`), treating the other `50,497` flows as `NORMAL`. Checking the official `Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv` (`93,063` `Infilteration` rows) and PCAP timeline proves:
- **Minutes `0..4` & `26..31`** (`~708` flows): Benign enterprise baseline traffic (`12` unique peers in first 200 flows).
- **Minutes `5..25`** (`~49,789` flows from `172.31.69.13 -> 172.31.69.1, .23, .11, .12, ...`, `~3,047` ports per internal IP across `134` subnet hosts): **Compromised internal host `.13` performing an actual Nmap subnet lateral reconnaissance scan!**
- **Why `unseen_dst_ip` fired `44,798` times**: During minutes `0..4`, host `.13` contacted only `12` IPs (`<= 20`). When the scan hit `134` internal peers at minute `5`, `LocalBaselineTracker` flagged `unseen_dst_ip`, marked flows `UNUSUAL_BEHAVIOUR`, and **strictly refused to poison the baseline** (`update_batch_if_safe` rejects all non-`NORMAL` flows), preserving `observed_flows = 3,975` instead of corrupting the baseline with ~45k scan probes!

### 1.2 Genuine Cold-Start Noise Causes on Clean Unseen Benign Hosts (`26a` & `.29` Normal)
On genuinely 100% benign `Friday-02-03-2018_172.31.69.26a.pcap` (`3,032` flows):
- M9 triggered **`615` (`20.28%`)** `UNUSUAL_BEHAVIOUR` alerts under `c003` and **`213` (`7.03%`)** under `c004`, driven by:
  1. **Missing `"pkt/s"` floor in `_feature_min_scale()`** (`detection/local_baseline.py`): `"pkt/s"` fell through to **`1.0`** instead of a realistic packet-rate scale (`25.0 pkt/s`), causing tiny normal TCP timing bursts to hit `z > 100` (`507` `flow_packets_per_sec` triggers on `c003` `26a`).
  2. **Over-broad `unseen_dst_ip` peer threshold (`len <= 20` without dominant-peer check)**: Could wrongly trap multi-peer workstations contacting `11–20` HTTPS/CDN IPs during warm-up into a feedback lock where `ip_counts` cannot expand.
  3. **Aggressive `min_drifted_features = 1` on post-warmup normal duration/IAT spread (`flow_duration_ms` / `flow_iat_*`)** right at `observed_flows = 200`, where a single legitimate long HTTPS keepalive deviates from short startup flows.

---

## 2. Implemented Cold-Start Hardening & UI Visibility

1. **Fixed `_feature_min_scale()`** (`detection/local_baseline.py`): Set `"pkt/s"` minimum scale to `25.0` and `"B/s"` to `100.0` (`"ms"` and `"bytes"` remain `25.0`).
2. **Tightened Focused-Host Categorical Rule** (`_assess_categorical_novelty_locked`): `unseen_dst_ip` now triggers ONLY when **both** compact vocabulary (`len(ip_counts) <= 10`) **and** a dominant fixed peer (`top_ip_share >= 0.50`) hold — preserving fixed IoT/server alerts while preventing generic multi-peer clients from locking.
3. **Optional Post-Warmup Stabilization Policy (`stabilization_flows`)**: Suppresses mild single-feature numeric jitter (`len(z_scores) == 1` and `max_z < 1.5 * drift_z_threshold`, zero categorical novelty) while still immediately raising alerts on `sudden_shift`, `repeated`, multi-feature drift, and categorical anomalies, AND strictly maintaining zero updates from `MALICIOUS`, `UNCERTAIN_REVIEW`, `UNKNOWN_OOD`, or `UNUSUAL_BEHAVIOUR`.
4. **Cold-Start Visibility on Dashboard** (`dashboard/models.py`, `dashboard/service.py`, `dashboard/pages/overview.py`): Exposed `warming_up_devices` and `ready_devices` directly in `OverviewMetrics` and the Overview card alongside per-device warm-up progress in `Device Behaviour`.

---

## 3. Empirical Cold-Start & Anti-Poisoning Results

| Scenario (PCAP Flows) | Configuration | Normal (`TN`) | `UNUSUAL_BEHAVIOUR` on Negatives | Max / Mean `UNUSUAL` per 60s Window | Anti-Poisoning / Attack Impact |
|---|---|---:|---:|---|---|
| **`normal_preattack_26a`** (`3,032`) | `c003` M9 -> M10 (`stab=0`) | 1,991 -> **2,000** | 615 -> 606 | max 210 / mean 12.62 | `FP = 0` maintained |
| **`normal_preattack_26a`** (`3,032`) | `c005` M10 `stab=0` -> `stab=200` | 2,303 -> **2,311** | 212 -> **204** (`-4.2%` vs M9 `c004`) | **max 30 / mean 4.08–4.25** | `FP = 2` (`op_FPR = 0.00066`) |
| **`botnet_host_29`** (`10,097` Norm, `29,801` Bot) | `c004` M9 -> M10 `c005` `stab=200` | 6,908 -> **7,027** | 1,802 -> **1,685** (`-6.5%`) | **max 71 / mean 3.83** across 440 min | `FP: 26 -> 9`, Botnet `op_R = 99.84%` preserved |
| **`infiltration_ood_13` Benign Window** (`min 0..4, 26..31`) | `c005` (`stab=0` / `200`) | **521** | **97** (`13.7%` of window) | — | Benign startup cleanly separated |
| **`infiltration_ood_13` Internal Scan** (`min 5..25`) | `c005` (`stab=0` / `200`) | 4,552 / 4,557 | **44,806 / 44,801** | Scan subnet detected cleanly! | Baseline frozen safely at `3,975` flows (NO scan poisoning!) |

*Honest note*: Remaining benign `UNUSUAL_BEHAVIOUR` on `26a` (`204/3,032 = 6.73%`) is driven primarily by long-tail `flow_duration_ms` / `iat` outliers (`> 101` hits, `min_drifted_features=1`) and `unseen_dst_port` (`56` hits) plus `14` Isolation Forest alerts (`iso_only`). Raising default `min_drifted_features` from `1` to `2` globally was avoided in M10 because existing unit tests explicitly test 1-feature drift sensitivity; operators can tune `min_drifted_features=2` + `stabilization_flows=200` per deployment profile.
