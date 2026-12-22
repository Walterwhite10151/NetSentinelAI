# NETSENTINEL AI 2.0 — Training Handover for Ayush

**Prepared by:** Krish (Dataset Engineering, Feature Engineering & Preprocessing)  
**Target Recipient:** Ayush (Model Training, Evaluation, Calibration & `DecisionPolicy` Optimization)  
**Schema Version:** `2.0.0`  
**Canonical Schema SHA-256:** `6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`

> [!IMPORTANT]
> **No real datasets were present locally during preparation.** This handover documents the exact, verified, reproducible pipeline so Ayush can run `scripts/prepare_dataset.py` immediately once local datasets are acquired, and consume the resulting training-ready `.npz` splits directly with `ModelManager.fit_from_canonical()`. No final model accuracy is claimed here.

---

## 1. Selected Datasets

| Role | Dataset | Recommended Artifact | Official Source |
|---|---|---|---|
| **Primary (Training)** | **CIC-IDS2017** | **Preferred:** Raw `.pcap` files replayed via `agent/flow_aggregator.py` (`extract_raw_flows_from_pcap`) for exact L3 IP-layer parity. **CSV Fallback:** `GeneratedLabelledFlows.zip` (`TrafficLabelling` CSVs retaining `Source IP`, `Destination Port`, `Timestamp`). | <https://www.unb.ca/cic/datasets/ids-2017.html> |
| **Secondary (External Validation)** | **CSE-CIC-IDS2018** | Processed CSVs or raw PCAPs (`s3://cse-cic-ids2018/`, `--no-sign-request --region ca-central-1`). | <https://www.unb.ca/cic/datasets/ids-2018.html> |
| **Optional OOD Stress Test** | **UNSW-NB15** | Raw PCAP replay only (CSVs lack **11** canonical features in raw 4-file CSVs / **12** in pre-split CSVs & differ in taxonomy). | <https://research.unsw.edu.au/projects/unsw-nb15-dataset> |

Full rationale, licensing, and byte-layer caveats: see [DATASET_SELECTION_REPORT.md](DATASET_SELECTION_REPORT.md).

---

## 2. Canonical 28 Features (Strict Order)

Exact ordering matches `detection.schema.CANONICAL_FEATURE_NAMES`:

1. `flow_duration_ms` (`[0.0, 86400000.0]` ms)
2. `total_fwd_packets` (`[0.0, 1e9]`)
3. `total_bwd_packets` (`[0.0, 1e9]`)
4. `total_fwd_bytes` (`[0.0, 1e12]`, L3+L4+payload IP-layer bytes)
5. `total_bwd_bytes` (`[0.0, 1e12]`, L3+L4+payload IP-layer bytes)
6. `flow_bytes_per_sec` (`[0.0, 1e12]`, recomputed with `max(dur_s, 1e-3)`)
7. `flow_packets_per_sec` (`[0.0, 1e9]`, recomputed with `max(dur_s, 1e-3)`)
8. `fwd_packet_len_mean` (`[0.0, 65535.0]` bytes)
9. `fwd_packet_len_std` (`[0.0, 65535.0]` bytes, `ddof=0`)
10. `bwd_packet_len_mean` (`[0.0, 65535.0]` bytes)
11. `bwd_packet_len_std` (`[0.0, 65535.0]` bytes, `ddof=0`)
12. `packet_len_min` (`[0.0, 65535.0]` bytes)
13. `packet_len_max` (`[0.0, 65535.0]` bytes)
14. `flow_iat_mean_ms` (`[0.0, 86400000.0]` ms)
15. `flow_iat_std_ms` (`[0.0, 86400000.0]` ms, `ddof=0`)
16. `fwd_iat_mean_ms` (`[0.0, 86400000.0]` ms)
17. `bwd_iat_mean_ms` (`[0.0, 86400000.0]` ms)
18. `syn_flag_ratio` (`[0.0, 1.0]`, `0.0` for non-TCP)
19. `ack_flag_ratio` (`[0.0, 1.0]`, `0.0` for non-TCP)
20. `fin_flag_ratio` (`[0.0, 1.0]`, `0.0` for non-TCP)
21. `rst_flag_ratio` (`[0.0, 1.0]`, `0.0` for non-TCP)
22. `psh_flag_ratio` (`[0.0, 1.0]`, `0.0` for non-TCP)
23. `down_up_ratio` (`[0.0, 1000.0]`, **byte ratio** `bwd_bytes / max(fwd_bytes, 1.0)`)
24. `dst_port_bucket` (`{0.0, 1.0, 2.0}`)
25. `is_tcp` (`{0.0, 1.0}`)
26. `is_udp` (`{0.0, 1.0}`)
27. `is_icmp` (`{0.0, 1.0}`)
28. `src_unique_dst_ports_window` (`[1.0, 65535.0]`, rolling 60s window per `src_ip` on forward TCP/UDP)

Complete per-feature audit: see [FEATURE_COMPATIBILITY_MATRIX.md](FEATURE_COMPATIBILITY_MATRIX.md).

---

## 3. Six-Class Label Taxonomy & Mappings

| Class ID | Canonical Label | CIC-IDS2017 / CSE-CIC-IDS2018 Mapped Raw Labels |
|---|---|---|
| `0` | `NORMAL` | `BENIGN` |
| `1` | `DOS_DDOS` | `DoS Hulk`, `DoS GoldenEye`, `DoS Slowloris`, `DoS Slowhttptest`, `DDoS`, `DDOS attack-LOIC-UDP`, `DDOS attack-HOIC`, `DoS attacks-*` |
| `2` | `PORT_SCAN` | `PortScan`, `Port Scan` |
| `3` | `BRUTE_FORCE` | `FTP-Patator`, `SSH-Patator`, `FTP-BruteForce`, `SSH-BruteForce` |
| `4` | `BOTNET` | `Bot`, `Botnet`, `Botnet ARES` |
| `5` | `WEB_ATTACK` | `Web Attack - Brute Force`, `Web Attack - XSS`, `Web Attack - Sql Injection`, `Brute Force -Web`, `Brute Force -XSS`, `SQL Injection` (all cp1252/UTF-8 dash variants handled) |
| *(excluded / OOD)* | `UNKNOWN` | `Infiltration`, `Infilteration` (2018 typo), `Heartbleed`, unrecognized labels (**NEVER mapped to `NORMAL`**) |

Use `--unknown-label-policy reject` for supervised training runs, and reserve `Infiltration`/`Heartbleed` rows as an out-of-taxonomy OOD evaluation set.

---

## 4. Reproducible Preparation Commands

```powershell
# 1. Inspect raw dataset headers, duplicates, missing/Inf counts, and label distribution
python scripts/inspect_dataset.py .\datasets\cic_ids2017\TrafficLabelling --output-json .\prepared\inspect_report.json

# 2. Prepare leak-free train/val/test splits + fitted preprocessor + monitoring reference + OOD stats
python scripts/prepare_dataset.py .\datasets\cic_ids2017\TrafficLabelling .\prepared\cic2017_v1 `
  --profile cic_ids2017_traffic_labelling `
  --chunk-size 50000 `
  --missing-policy reject `
  --inf-policy to_nan_then_handle `
  --bound-policy reject `
  --scaling none `
  --split-strategy session_aware `
  --unknown-label-policy reject `
  --seed 42

# 3. Validate prepared training matrix and check integrity against schema v2.0.0
python scripts/validate_dataset.py .\prepared\cic2017_v1\train.npz `
  --reference .\prepared\cic2017_v1\reference_distribution.json `
  --output-json .\prepared\cic2017_v1\train_validation.json
```

---

## 5. Output Directory Format (Training-Ready Bundle)

```text
prepared/cic2017_v1/
├── train.npz                       # Compressed NumPy archive: X, y_label, y_id, feature_names, schema_version, schema_hash
├── val.npz                         # Same format — transformed using TRAIN-ONLY fitted preprocessor
├── test.npz                        # Same format — held-out evaluation split
├── preprocessor_bundle.json        # Portable JSON config + train-only fitted stats + SHA-256 checksum
├── reference_distribution.json     # Per-feature PSI bins, 101 quantiles, moments, protocol distribution
├── ood_stats.json                  # Exact Martin-compatible OODReferenceStats JSON (class_profiles)
├── ood_reference_metadata.json     # Dataset provenance, sample counts per class, SHA-256, non-attack disclaimer
└── dataset_manifest.json           # Full audit trail (ingestion, label, feature, validation, split, preprocessing reports)
```

### Loading Example for Ayush

```python
import numpy as np
from detection.model_manager import ModelManager

train = np.load("prepared/cic2017_v1/train.npz", allow_pickle=False)
val = np.load("prepared/cic2017_v1/val.npz", allow_pickle=False)
test = np.load("prepared/cic2017_v1/test.npz", allow_pickle=False)

X_train, y_train = train["X"], train["y_label"]
X_val, y_val = val["X"], val["y_label"]
X_test, y_test = test["X"], test["y_label"]

# Pass directly into ModelManager or Ayush's training/calibration harness
# Note: Use --scaling none for tree models (RF/XGB/IsolationForest) & OODReferenceStats parity!
```

---

## 6. Splitting & Leakage-Prevention Guidance

- **Default:** `session_aware` (keeps capture files/days disjoint across `train`/`val`/`test` when ≥3 files/sessions are present; otherwise falls back to chronological `time_based` splitting).
- **Important:** Do **not** switch to random `stratified` splitting when evaluating final generalization—CIC-IDS2017 flows within the same capture burst are temporally correlated and random splits inflate apparent F1/ROC-AUC.
- **Fit Discipline:** `FlowPreprocessor`, `ReferenceDistribution`, and `OODReferenceArtifact` are ALL fitted strictly on `train` indices only.
- **Imputation & Missingness:** Default `missing_policy="reject"` and `unsupported_window_policy="mark_unsupported"` ensure zero fabricated values enter training.

---

## 7. Critical Limitations Ayush Must Account For

1. **Byte-Layer Skew (CSV vs Live):** CIC-IDS2017/2018 CSV byte counts are **L4 payload bytes**, whereas live capture (`agent/platform_adapter.py`) reports **L3 IP-layer total bytes**. Do **not** train on CSVs and claim calibrated live thresholds without validating on PCAP-replayed flows.
2. **Class Imbalance:** `WEB_ATTACK` (especially SQLi) and `BOTNET` are heavily underrepresented in CIC-IDS2017 compared to `BENIGN` and `DOS_DDOS`. Report per-class PR-AUC, macro-F1, and calibrated ECE alongside overall accuracy.
3. **CSE-CIC-IDS2018 Missing `PORT_SCAN` & IPs:** When running external validation on CSE-CIC-IDS2018 ML CSVs, expect `PORT_SCAN` to be absent and `src_unique_dst_ports_window` to be unsupported unless raw PCAPs or IP-retaining CSVs (`Thuesday-20-02-2018`) are used.
4. **Scaling Warning:** Only use `--scaling standard|robust|minmax` for separate linear/neural baseline experiments; Martin's `DetectionEngine` and `OODReferenceStats` expect unscaled canonical physical units (`--scaling none`).
5. **Real-Dataset Status:** `NOT VERIFIED` until Ayush runs `scripts/prepare_dataset.py` on locally acquired datasets.
