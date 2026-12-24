# NETSENTINEL AI 2.0 — Ayush's Dataset Validation & Compatibility Report

**Author:** Ayush (ML Model Training, Evaluation, Calibration & Validation)  
**Date:** 2026-12-23  
**Schema Version:** `2.0.0` (`CANONICAL_SCHEMA_HASH = 6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`)  
**Starting Point:** [FEATURE_COMPATIBILITY_MATRIX.md](FEATURE_COMPATIBILITY_MATRIX.md) & [DATASET_SELECTION_REPORT.md](DATASET_SELECTION_REPORT.md)

---

## 1. Executive Summary & Acquisition Status

| Dataset | Role | Acquisition Status | Source & Integrity | Compatibility Verdict |
|---|---|---|---|---|
| **CIC-IDS2017** (`TrafficLabelling` CSVs) | **Primary Training** | **`VERIFIED` (Downloaded & Prepared)** | HuggingFace mirror `bencorn/CICIDS2017` (`csvs/GeneratedLabelledFlows.zip`, **271 MB**, SHA-256 `7bdbef286f8893f31c6db12105fa097fa5c2dcc6733179037a08129d150ea27a`). Original UNB direct links (`205.174.165.80` / `cicresearch.ca`) redirect via HTTP `302` to `https://www.unb.ca/cic/datasets/index.html`. | **28/28** features mapped/reconstructed (**12 exact, 16 with documented CICFlowMeter L4-payload/unit/flag caveats**). **0 unsupported** columns. |
| **CSE-CIC-IDS2018** (AWS Open Data CSVs) | **Secondary External Validation** | **Staged Download (AWS S3)** | Official AWS Open Data bucket `https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/` (HTTP `200 OK`, anonymous `--no-sign-request`). Selective day-level CSVs: `Wednesday-14-02-2018` (`BRUTE_FORCE`), `Thursday-15-02-2018` (`DOS_DDOS`), `Friday-02-03-2018` (`BOTNET`), `Friday-23-02-2018` (`WEB_ATTACK`). | **27/28** features available (**1 unsupported:** `src_unique_dst_ports_window` omitted because most 2018 ML CSVs strip `Src IP`). `PORT_SCAN` absent as a distinct label. |
| **UNSW-NB15** | **Excluded from Canonical Supervised Training** | Not downloaded | Authoritative portal: `https://research.unsw.edu.au/projects/unsw-nb15-dataset` | **Excluded** — missing **11** canonical features (raw 4-file CSVs) / **12** (pre-split CSVs) and incompatible taxonomy (`Fuzzers`, `Exploits`, `Generic`, `Shellcode`, `Worms`, `Backdoors`, `Analysis`). |

> [!IMPORTANT]
> **Datasets are NOT blindly combined.** CIC-IDS2017 is used strictly as the primary training source. CSE-CIC-IDS2018 is kept strictly separate as an external cross-year/cross-topology validation set (with missing `src_unique_dst_ports_window` explicitly tracked).

---

## 2. Local Hardware & Storage Assessment

- **OS:** macOS (`darwin`, Apple Silicon, **10 CPU cores**)
- **RAM:** **16 GiB**
- **Free Disk Space:** **84 GiB** available (`228 GiB` total)
- **Python Environment:** `.venv` running **Python 3.12.16** (`numpy 2.5.5`, `pandas 3.1.2`, `scikit-learn 1.10.0`, `xgboost 3.5.0`, `shap 0.54.1`, `pydantic 2.14.4`, `joblib 1.6.0`, `pytest 9.2.0`)
- **Dataset footprint:** CIC-IDS2017 zip (`271 MB`) + extracted CSVs (`1.15 GB`) + prepared `.npz` splits (`125 MB` compressed).

---

## 3. Dataset Comparison (Audited)

| Criterion | CIC-IDS2017 (`TrafficLabelling`) | CSE-CIC-IDS2018 (AWS S3 ML CSVs) | UNSW-NB15 (CSVs) |
|---|---|---|---|
| **Canonical 6-class coverage** | **6 / 6** (`NORMAL`, `DOS_DDOS`, `PORT_SCAN`, `BRUTE_FORCE`, `BOTNET`, `WEB_ATTACK`) | **5 / 6** (`PORT_SCAN` absent) | **3 / 6** (`NORMAL`, `DOS_DDOS`, `PORT_SCAN` only) |
| **Raw rows (audited/documented)** | **2,830,743** non-empty (+ **288,602** blank trailing rows in WebAttacks CSV) | ~16.2M across 10 days (4 selected days ~1.4 GB) | 2.54M raw / 257k pre-split |
| **Feature coverage (of 28)** | **28 / 28** (with L4 payload caveat) | **27 / 28** (missing `src_unique_dst_ports_window`) | **17 / 28** raw / **16 / 28** pre-split |
| **PCAP availability** | Yes (~100+ GB full archive) | Yes (AWS S3 `Original Network Traffic and Log data/`) | Yes (~100 GB) |
| **Byte semantics** | `l4_payload_only` (differs from live `l3_ip_total`) | `l4_payload_only` (differs from live `l3_ip_total`) | `extractor_specific` (Argus/Bro) |
| **Leakage risks** | High exact-duplicate rate (`614,433` dups + `39,312` contradictory rows on 28 canonical features); single-day campaigns for 4 attack classes | Multi-day capture shifts; repeated header rows (`Label == 'Label'`) | Overlapping pre-split windows; missing core features |

---

## 4. Real CIC-IDS2017 File-by-File Audit (`TrafficLabelling`)

| CSV File | Encoding | Raw Rows | Empty Trailing Rows | Non-Empty Rows | Exact File Dups | Negative Duration | Canonical Rows | `UNKNOWN` (OOD) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `Monday-WorkingHours.pcap_ISCX.csv` | `utf-8-sig` | 529,918 | 0 | 529,918 | 34 | 15 | 529,918 | 0 |
| `Tuesday-WorkingHours.pcap_ISCX.csv` | `utf-8-sig` | 445,909 | 0 | 445,909 | 4 | 17 | 445,909 | 0 |
| `Wednesday-workingHours.pcap_ISCX.csv` | `utf-8-sig` | 692,703 | 0 | 692,703 | 17 | 21 | 692,692 | 11 (`Heartbleed`) |
| `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | **`cp1252`** | 458,968 | **288,602** | 170,366 | 1 | 11 | 170,366 | 0 |
| `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | `utf-8-sig` | 288,602 | 0 | 288,602 | 142 | 4 | 288,566 | 36 (`Infiltration`) |
| `Friday-WorkingHours-Morning.pcap_ISCX.csv` | `utf-8-sig` | 191,033 | 0 | 191,033 | 2 | 9 | 191,033 | 0 |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | `utf-8-sig` | 286,467 | 0 | 286,467 | 1 | 36 | 286,467 | 0 |
| `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | `utf-8-sig` | 225,745 | 0 | 225,745 | 2 | 2 | 225,745 | 0 |
| **TOTAL** | — | **3,119,345** | **288,602** | **2,830,743** | **203** | **115** | **2,830,696** | **47** |

### Real Integration Defect Discovered & Fixed
- **Defect in `data_pipeline/ingestion.py` (`_detect_encoding`):** Previously sampled only the first 64 KB of each CSV. In `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`, the first 64 KB are pure ASCII `BENIGN` rows, causing `_detect_encoding()` to return `utf-8-sig` and then crash mid-file with `UnicodeDecodeError: 'utf-8' codec can't decode byte 0x96` on the `cp1252` en-dash in `Web Attack – Brute Force`.
- **Surgical fix:** Updated `_detect_encoding()` to stream-validate the entire file using `codecs.getincrementaldecoder()` in 256 KB chunks (O(1) RAM). Confirmed `cp1252` is now detected automatically. Regression test added in `tests/test_training_pipeline.py::test_detect_encoding_handles_mid_file_cp1252_byte`.

---

## 5. Critical Feature Compatibility Verification (Measured on Real Data)

All 28 canonical features were audited against `FEATURE_COMPATIBILITY_MATRIX.md` on the actual CIC-IDS2017 CSVs:

- **Status Breakdown (CIC-IDS2017 `TrafficLabelling` CSVs):**
  - `DIRECTLY AVAILABLE` (unit-converted where needed, `µs → ms`): `12` exact features (`total_fwd_packets`, `total_bwd_packets`, `flow_duration_ms`, `fwd_packet_len_std`, `bwd_packet_len_std`, `flow_iat_mean_ms`, `flow_iat_std_ms`, `fwd_iat_mean_ms`, `bwd_iat_mean_ms`, `dst_port_bucket`, `is_tcp`, `is_udp`, `is_icmp` — note `ddof=1` vs `0` minor difference on small packet counts).
  - `RECONSTRUCTABLE` (recomputed deterministically by Krish's `FeatureEngineer`):
    - `flow_bytes_per_sec`, `flow_packets_per_sec` — **recomputed** with canonical `1e-3` s floor (eliminated **all** raw CICFlowMeter `Infinity`/`NaN` values; **34** `Inf` rows observed in raw Friday DDoS alone!).
    - `down_up_ratio` — **recomputed** as byte ratio `clip(total_bwd_bytes / max(total_fwd_bytes, 1.0), 0.0, 1000.0)`. On real Friday DDoS (`225,745` flows), CICFlowMeter's integer packet-based `Down/Up Ratio` disagreed with the canonical byte ratio by `> 0.5` on **134,283 flows (59.48%)** (median CIC `1.00` vs. canonical `3.10`)!
    - `syn/ack/fin/rst/psh_flag_ratio` — computed as `flag_count / max(total_packets, 1.0)` (`0.0` for non-TCP). Verified `SYN Flag Count > total_packets` = `0` on Friday DDoS.
    - `src_unique_dst_ports_window` — **reconstructed** chronologically per capture day using `RollingDstPortWindow(window_seconds=60.0)` matching `agent/window_aggregator.py`. Real training quantiles confirmed strong physical separation:
      - `NORMAL`: p10=`2.0`, p50=`4.0`, p90=`9.0`, p99=`2,344.0`, max=`3,562.0`
      - `DOS_DDOS`: p10=`1.0`, p50=`1.0`, p90=`13.0`, p99=`27.0`
      - `PORT_SCAN`: p10=`80.1`, p50=`995.0`, p90=`997.0`, max=`997.0`
      - `BRUTE_FORCE`: p10=`1.0`, p50=`1.0`, p90=`1.0`, p99=`26.0`
      - `BOTNET`: p10=`3.0`, p50=`6.0`, p90=`48.0`, p99=`64.0`
      - `WEB_ATTACK`: p10=`1.0`, p50=`1.0`, p90=`1.0`, max=`1.0`
  - **Known Live-vs-CSV Skew (`l4_payload_only` vs `l3_ip_total`):**
    - On real Friday DDoS, **5,030 flows (2.23%)** report `0` total forward AND backward bytes (pure TCP control/ACK packets with zero L4 payload). Live capture (`agent/platform_adapter.py`) measures L3 IP-layer total bytes (≥ 40 bytes IPv4+TCP). **Therefore CSV-trained models MUST NOT be claimed live-calibrated without PCAP-replayed validation.**
  - **Timestamp Resolution Nuance:** Monday uses `dd/mm/yyyy HH:MM:SS` (24h, second precision); Tue–Fri `TrafficLabelling` files use `d/m/yyyy H:MM` (12h without AM/PM, minute precision). Flows within the same minute share timestamps inside the 60s window.
  - `UNSUPPORTED` in CIC-IDS2017 `TrafficLabelling`: **0 / 28**.
  - `REQUIRES PCAP` for exact L3 IP-layer parity: `total_fwd_bytes`, `total_bwd_bytes`, `fwd_packet_len_mean`, `bwd_packet_len_mean`, `packet_len_min`, `packet_len_max`, `flow_bytes_per_sec`, `down_up_ratio`.

---

## 6. Label Normalization & Data Cleaning Results

### Before vs. After Normalization (`data_pipeline.label_mapping.LabelNormalizer`)

| Original Raw Label | Count (Non-Empty) | Canonical Class |
|---|---:|---|
| `BENIGN` | 2,273,097 | `NORMAL` |
| `DoS Hulk` | 231,073 | `DOS_DDOS` |
| `DDoS` | 128,027 | `DOS_DDOS` |
| `DoS GoldenEye` | 10,293 | `DOS_DDOS` |
| `DoS slowloris` | 5,796 | `DOS_DDOS` |
| `DoS Slowhttptest` | 5,499 | `DOS_DDOS` |
| `PortScan` | 158,930 | `PORT_SCAN` |
| `FTP-Patator` | 7,938 | `BRUTE_FORCE` |
| `SSH-Patator` | 5,897 | `BRUTE_FORCE` |
| `Bot` | 1,966 | `BOTNET` |
| `Web Attack – Brute Force` | 1,507 | `WEB_ATTACK` |
| `Web Attack – XSS` | 652 | `WEB_ATTACK` |
| `Web Attack – Sql Injection` | 21 | `WEB_ATTACK` |
| `Infiltration` | 36 | `UNKNOWN` *(excluded; saved to `unknown_ood.npz`)* |
| `Heartbleed` | 11 | `UNKNOWN` *(excluded; saved to `unknown_ood.npz`)* |

*(Zero unknown attack labels were coerced to `NORMAL`.)*

### Deduplication & Cleaning Impact (28 Canonical Features)

| Step | Rows Affected | Remaining Clean Rows |
|---|---:|---:|
| Raw non-empty canonical rows | — | 2,830,696 |
| `FlowPreprocessor` physical-bounds rejection (negative `flow_duration_ms`) | −115 | 2,830,581 |
| Contradictory duplicate feature vectors (`546` groups w/ conflicting labels) | −39,312 | 2,791,269 |
| Exact duplicate 28-feature canonical vectors (kept earliest chronological) | −614,433 | **2,176,836** |

> [!WARNING]
> **Severe `PORT_SCAN` deduplication effect:** `PORT_SCAN` dropped from `158,930` raw flows to **`7,060` unique canonical vectors** (95.6% duplicates / contradictory minimal SYN probes shared with `BENIGN`). Evaluating on deduplicated vectors is far more honest than inflating recall/accuracy with 150k repeated identical scan probes!

### Final Leak-Free Split Class Distribution (`within_file_class_chronological_with_embargo`)

| Class | Train (70%) | Val (15%) | Test (15%, Untouched) | Total Clean Unique |
|---|---:|---:|---:|---:|
| `NORMAL` | 1,284,625 | 275,278 | 274,877 | 1,834,780 |
| `DOS_DDOS` | 225,288 | 48,276 | 48,177 | 321,741 |
| `PORT_SCAN` | 4,942 | 1,059 | 1,009 | 7,010 |
| `BRUTE_FORCE` | 6,361 | 1,363 | 1,313 | 9,037 |
| `BOTNET` | 1,158 | 248 | 200 | 1,606 |
| `WEB_ATTACK` | 1,410 | 302 | 252 | 1,964 |
| **Total** | **1,523,784** | **326,526** | **325,828** | **2,176,138** *(+698 embargo dropped)* |

- **Cross-split exact canonical duplicate overlap:** `train ∩ val = 0`, `train ∩ test = 0`, `val ∩ test = 0`.
- **Why not pure file-level `session_aware` splitting on CIC-IDS2017?** Four attack families (`PORT_SCAN`, `BRUTE_FORCE`, `BOTNET`, `WEB_ATTACK`) each appear in only **one** capture day file; file-level splitting would omit entire classes from train or test. Chronological splitting within each `(source_file, canonical_class)` timeline with temporal embargo keeps all 6 classes evaluable while preventing random row interleaving. True cross-day / cross-topology generalization is evaluated separately on **CSE-CIC-IDS2018**.
