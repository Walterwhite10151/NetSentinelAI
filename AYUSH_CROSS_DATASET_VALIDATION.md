# NETSENTINEL AI 2.0 — Ayush's Cross-Dataset External Validation Report (CIC-IDS2017 → CSE-CIC-IDS2018)

**Author:** Ayush (ML Model Training, Evaluation, Calibration & Validation)  
**Date:** 2026-12-23  
**Git Branch:** `feature/ayush-model-training`  
**Training Dataset:** CIC-IDS2017 (`prepared/cic2017_v1`, `candidate_001`)  
**External Validation Dataset:** CSE-CIC-IDS2018 (`datasets/cse_cic_ids2018/` → `prepared/cse_cic_ids2018_v1/external_val.npz`)  
**Overall Cross-Dataset Generalization Status:** **`VERIFIED — SEVERE COVARIATE SHIFT / GENERALIZATION GAP OBSERVED`**

> [!IMPORTANT]
> **Strict Isolation:** CSE-CIC-IDS2018 was NEVER used during training, calibration, or threshold tuning. It is evaluated strictly as an external, independent cross-year / cross-topology testbed benchmark.

---

## 1. Acquired External Validation Files & Integrity

Downloaded from HuggingFace mirror `bencorn/CICIDS2018` (`Processed_Traffic_Data_for_ML_Algorithms/`) after direct AWS S3 (`s3://cse-cic-ids2018/`) throttled at ~0.3 MB/s:

| File | Size | SHA-256 | Raw Rows | Repeated Headers | Profile |
|---|---:|---|---:|---:|---|
| `Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv` | 342 MB | `acff8bc61376ee031d80878ee6099e0b1a87a1bd711d8068298421418c9f8147` | 1,048,575 | 0 | `cse_cic_ids2018_csv` |
| `Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv` | 359 MB | `fa2947a8256d81ee9103ae16139d62d0e17aa23e696ee80d9e76fb51c01c9c4b` | 1,048,575 | 0 | `cse_cic_ids2018_csv` |
| `Friday-02-03-2018_TrafficForML_CICFlowMeter.csv` | 336 MB | `d96f38e7496aba83475031e6fb8c6fdf1abf6aa1b71325a917798f3c7de93de1` | 1,048,575 | 0 | `cse_cic_ids2018_csv` |
| **Total** | **1.04 GB** | — | **3,145,725** | **0** | — |

---

## 2. Feature Compatibility & Label Mapping Audit

### Feature Compatibility (27 / 28 Canonical Features)
- **Supported (27 / 28):** Same CICFlowMeter L4-payload-byte semantics (`l4_payload_only`), µs → ms conversion, recomputed `flow_bytes_per_sec` / `flow_packets_per_sec`, and recomputed byte `down_up_ratio`.
- **Unsupported (1 / 28):** `src_unique_dst_ports_window` is **`UNSUPPORTED`** because these CSE-CIC-IDS2018 ML CSVs strip `Src IP` / `Dst IP`.
  - Under `FeatureEngineeringConfig(unsupported_window_policy="mark_unsupported")`, `FeatureEngineer` flags `src_unique_dst_ports_window` as unsupported (`NaN`) and refuses silent fabrication.
  - To run inference through the 28-feature `ModelManager`, we explicitly opted into `unsupported_window_policy="impute_constant_1"` (`1.0` for all 2018 flows) and report this **degraded parity** explicitly below.

### Label Normalization & Deduplication (`LabelNormalizer`)

| Original Label | Raw Count | Canonical Class | Unique Clean Eval Count |
|---|---:|---|---:|
| `Benign` | 2,426,087 | `NORMAL` | 1,714,575 |
| `DoS attacks-GoldenEye` | 41,508 | `DOS_DDOS` | 51,263 |
| `DoS attacks-Slowloris` | 10,990 | `DOS_DDOS` | *(combined above)* |
| `FTP-BruteForce` | 193,360 | `BRUTE_FORCE` | 94,038 |
| `SSH-Bruteforce` | 187,589 | `BRUTE_FORCE` | *(combined above)* |
| `Bot` | 286,191 | `BOTNET` | 143,977 |
| *(Absent in 2018 3-day subset)* | 0 | `PORT_SCAN`, `WEB_ATTACK` | 0 |

- **Cleaning:** `5` rows rejected by `FlowPreprocessor` (`physical_bound_violation`), `1,141,867` exact 28-feature duplicates removed → **`2,003,853` unique canonical flows** saved to `prepared/cse_cic_ids2018_v1/external_val.npz`.

---

## 3. Distribution Shift Analysis (2018 vs. 2017 Training Reference)

Measured via `data_pipeline.distribution_monitor.DataQualityMonitor` against `prepared/cic2017_v1/reference_distribution.json`:

| Rank | Feature | PSI | KS Statistic | Cause of Shift |
|---:|---|---:|---:|---|
| 1 | `src_unique_dst_ports_window` | **11.5373** | **0.8416** | `UNSUPPORTED` in 2018 ML CSVs (`1.0` constant) vs 60s reconstructed window in 2017 (`NORMAL` median `4.0`). |
| 2 | `packet_len_max` | **2.6699** | 0.2277 | Different AWS enterprise MTU / application payload mix vs UNB 2017 testbed. |
| 3 | `fwd_iat_mean_ms` | **1.8130** | 0.2992 | AWS cloud network timing vs local UNB LAN capture. |
| 4 | `bwd_packet_len_std` | **1.6788** | 0.2332 | Responder packet size variance shift. |
| 5 | `bwd_packet_len_mean` | **1.5825** | 0.1590 | Responder payload size shift. |
| 6 | `bwd_iat_mean_ms` | **1.1703** | 0.2157 | Cloud RTT / server response timing shift. |
| 7 | `flow_duration_ms` | **0.8410** | 0.1834 | Flow lifetime shift. |
| 8 | `total_fwd_bytes` | **0.6667** | 0.1990 | Forward payload volume shift. |

---

## 4. Cross-Dataset Evaluation Results (`candidate_001`, `N = 2,003,853`)

### Binary (`NORMAL` vs `ATTACK` at `attack_threshold = 0.15`)

| Model | Precision | Recall | F1 | ROC-AUC | PR-AUC | FPR | FP / 1k Benign | Brier | ECE | Confusion Matrix `[[TN, FP], [FN, TP]]` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `rf_binary` | 0.2263 | **0.9995** | 0.3690 | **0.7706** | **0.3349** | 0.57659 | 576.59 | **0.12520** | **0.13146** | `[[725976, 988599], [147, 289131]]` |
| `xgb_binary` | **0.2766** | 0.9589 | **0.4294** | 0.6624 | 0.2354 | **0.42309** | **423.09** | 0.13997 | 0.16708 | `[[989157, 725418], [11878, 277400]]` |
| `weighted_binary_ensemble` | 0.2428 | 0.9992 | 0.3906 | 0.7396 | 0.2683 | 0.52581 | 525.81 | 0.12782 | 0.10505 | `[[813034, 901541], [222, 289056]]` |

### Multiclass (Present Classes: `NORMAL`, `DOS_DDOS`, `BRUTE_FORCE`, `BOTNET`)

| Model | Accuracy | Macro F1 (4-cls) | Weighted F1 | `NORMAL` F1 | `DOS_DDOS` P / R / F1 | `BRUTE_FORCE` P / R / F1 | `BOTNET` P / R / F1 |
|---|---:|---:|---:|---:|---|---|---|
| `rf_multiclass` | 0.8561 | 0.2940 | 0.7955 | 0.9222 | 0.899 / 0.148 / 0.254 | 0.091 / 0.000 / 0.000 | 0.000 / 0.000 / 0.000 |
| `xgb_multiclass` | 0.6710 | **0.5646** | 0.7565 | 0.7889 | 0.642 / 0.438 / 0.520 | 0.000 / 0.000 / 0.000 | **0.939 / 0.959 / 0.949** |
| `weighted_multiclass_ensemble` | **0.8589** | 0.3657 | **0.8043** | **0.9238** | 0.786 / 0.408 / 0.537 | 0.011 / 0.000 / 0.001 | 0.992 / 0.001 / 0.002 |

### `DecisionEngine` Behaviour on 2018 (20,000-flow stratified subsample)
- **Benign routed to `UNCERTAIN_REVIEW` or `UNKNOWN_OOD`:** **`48.25%`** (inter-model disagreement & uncertainty gates actively flagged the cross-environment shift!)
- **Benign flagged `MALICIOUS` FPR:** `13.82%` (`138.22 FP/1k`, largely due to `attack_threshold = 0.15`)
- **Attack missed as `NORMAL` FNR:** `0.034%` (`0.000344`)

---

## 5. Key Generalization Conclusions & Limitations

1. **Models trained on CIC-IDS2017 CSVs do NOT generalize out-of-the-box to CSE-CIC-IDS2018** at `attack_threshold = 0.15` without environment-aware threshold recalibration and Feature 28 parity (`src_unique_dst_ports_window` caused a massive `PSI = 11.54` shift).
2. **`BOTNET` Model Divergence:** `xgb_multiclass` generalized remarkably well to 2018 `Bot` (`95.85%` recall, `93.93%` precision, `F1 = 0.9488`), whereas `rf_multiclass` predicted `0.00%` recall, pulling the 50/50 ensemble down to `0.0017` F1.
3. **`BRUTE_FORCE` Non-Transferability:** CIC-IDS2017 Patator brute-force patterns failed to generalize to 2018 `FTP-BruteForce`/`SSH-Bruteforce` (`F1 = 0.0005`).
4. **Safety Mechanisms Validated:** `DecisionEngine` routed **48.25%** of shifted 2018 benign flows to `UNCERTAIN_REVIEW` / `UNKNOWN_OOD` instead of silently trusting a single model.
5. **Reproducibility:**
   ```bash
   .venv/bin/python scripts/evaluate_models.py models/v2/candidate_001 prepared/cse_cic_ids2018_v1/external_val.npz --split-name cse_cic_ids2018_3day
   ```
