# NetSentinel AI 2.0 — M6: Resource-Aware CIC Data Acquisition & Training Completion Report

**Repository:** `Walterwhite10151/NetSentinelAI`  
**Milestone Branch:** `feature/martin-resource-aware-training`  
**Baseline Branch / SHA (M5):** `feature/martin-cic-real-training` (`626514a320ff7416792ac2616ac92afdd0e18a88`)  
**Untouched Main SHA:** `main` (`7095b0f71714832cfb02b795c801f24abb4d3158`)  

---

## 1. Executive Status Summary

| Workstream | Status | Notes |
| --- | --- | --- |
| Git Branch Safety & Out-of-Repo Storage | **RESOLVED** | Created `feature/martin-resource-aware-training` from `626514a320ff7416792ac2616ac92afdd0e18a88`; `main` untouched; all raw data, prepared splits, and `.joblib` model bundles reside on `D:\NetSentinelDatasets\`. |
| Hardware & Resource-Aware Streaming Upgrades | **RESOLVED** | Implemented constant-memory `RawPcapReader` / `RawPcapNgReader` + `parse_raw_packet_bytes()` fast path (~150x speedup) and HTTPS Range ZIP64 streaming extraction directly to `D:\`. |
| Official CIC-IDS2017 Acquisition | **NOT RESOLVED** | Official server `http://cicresearch.ca/CICDataset/CIC-IDS-2017/` (`205.174.165.80`) timed out on HTTP, HTTPS, and direct IP; no unofficial mirrors used. |
| Selective CSE-CIC-IDS2018 Acquisition | **PARTIALLY RESOLVED** | Acquired 8 official S3 PCAP files and 2 labeled CSVs (partial subset, not the ~446 GB full archive), verified via CRC-32 and SHA-256. |
| Label-to-PCAP Compatibility & Canonical L3 Data Prep | **RESOLVED** | Verified `cse_cic_ids2018` CSVs use `l4_payload_only` and strip `src_ip`/`dst_ip`/`src_port`; built `cse2018_l3_v1` directly from official PCAPs (`l3_ip_total`, 28/28 features, `SCHEMA_VERSION=2.0.0`). |
| First Real Candidate 003 Training & Validation | **PARTIALLY RESOLVED** | Trained RF binary/multiclass, XGB binary/multiclass, and Isolation Forest on real L3 PCAP data (`test=7,767`, unseen host `.29=39,898`), including strong `BOTNET` F1 (`0.9985` test; `0.6661` host-disjoint overall / `100%` forward initiator detection); `PORT_SCAN` support is `0`. |
| Real Model Bundle Export, `ModelManager` & `NetSentinelPipeline` Inference | **RESOLVED** | Real bundle (`2.0.0-cse2018-l3-003`) passed SHA-256 + L3 parity validation in `ModelManager.load_bundle()` and ran end-to-end inference and alerting through `NetSentinelPipeline`. |
| Cross-Dataset Validation (CIC-IDS2017 <-> CSE-CIC-IDS2018) | **NOT VERIFIED** | Blocked by official CIC-IDS2017 download timeout (`cicresearch.ca`). |

---

## 2. Environment & Hardware Constraints

Measured during M6 execution (`post-training` snapshot via `ctypes` `GlobalMemoryStatusEx` and `shutil.disk_usage`):

| Resource | Pre-Acquisition Measurement | Post-Training Measurement | Enforcement Strategy |
| --- | --- | --- | --- |
| CPU | 12 logical cores | 12 logical cores | Forced `n_jobs=1` in Candidate 003 training to avoid parallel RAM spikes. |
| System RAM (Total) | 6.83 GB | 6.83 GB | Avoided full PCAP/CSV in-memory loads; streaming extraction + chunked parsing kept Python peak training RAM at `20.628 MB`. |
| Free RAM | ~0.72–0.83 GB | 1.12 GB | Bounded per-PCAP extraction (`max_packets` / `max_flows`) where needed and serialized `.npz` splits (`train=2.02 MB`, `val=0.44 MB`, `test=0.44 MB`). |
| `C:\` Free Storage | ~4.05–4.07 GB | 3.59 GB (of 114.36 GB) | Stored zero raw datasets, prepared arrays, or trained models on `C:\`. |
| `D:\` Free Storage | ~322.30 GB | 320.65 GB (of 361.33 GB) | All raw PCAPs/CSVs, prepared splits, and Candidate 003 model bundles placed under `D:\NetSentinelDatasets\`. |

---

## 3. Code Changes Implemented for Resource-Aware Execution

1. **`agent/platform_adapter.py`**
   - Added `parse_raw_packet_bytes()` supporting Ethernet, IEEE 802.1Q VLAN, Linux SLL, and Raw IP frames with IPv4/IPv6 + TCP/UDP/ICMP header parsing matching `parse_scapy_packet()` `l3_ip_total` semantics without constructing full Scapy packet trees.
2. **`data_pipeline/feature_engineering.py`**
   - Upgraded `iter_raw_flows_from_pcap()` and `extract_raw_flows_from_pcap()` to stream packets through `RawPcapReader` / `RawPcapNgReader` + `parse_raw_packet_bytes()`, flushing completed flows every `flush_every_n_packets=10_000` packets and supporting `max_flows` bounds (with Scapy reader fallback for exotic link types). Reduced `Friday-02-03-2018_172.31.69.26.pcap` (`46.14 MB`, `32,155` flows) extraction time from `1h 15m` to `29.76s`.
3. **`training/dataset_provisioning.py`**
   - Implemented `_parse_zip64_extra()`, `list_remote_s3_zip_members()`, `extract_remote_s3_zip_member()`, and `download_official_s3_file()` using HTTPS `Range` requests to stream individual PCAP members directly out of multi-gigabyte S3 `.zip` archives with ZIP64 offset parsing, disk-space budget guards, CRC-32 validation, and SHA-256 checksums without downloading full `pcap.zip` archives.
4. **`training/dataset_preparer.py`**
   - Updated `ReproducibleDatasetPreparer.prepare_from_labeled_pcaps()` to support per-entry callable `label_fn(flow)` as well as per-entry `max_packets` and `max_flows` bounds.
5. **`training/dataset_loader.py`**
   - Updated `load_prepared_splits()` to fall back to `manifest.get("dataset_identity")` when `dataset_source` is absent in preparation manifests.
6. **`detection/pipeline.py`**
   - Lazy-imported `data_pipeline.config` (`FeatureEngineeringConfig`, `PreprocessingConfig`) and `data_pipeline.preprocessing.FlowPreprocessor` inside `NetSentinelPipeline.__init__` so standalone imports (`import data_pipeline; import detection`) no longer fail with a circular `ImportError`.
7. **`tests/test_feature_engineering.py`**
   - Added `test_parse_raw_packet_bytes_and_streaming_pcap_parity` (comparing `parse_raw_packet_bytes()` vs `parse_scapy_packet()` across Ethernet/VLAN/TCP/UDP/ICMP plus streaming `max_flows` bounds) and `test_labeled_pcap_preparer_accepts_callable_label_fn`.

---

## 4. Official Dataset Acquisition & Checksum Verification

### 4.1 CIC-IDS2017 (`NOT RESOLVED`)
- Official catalog page `https://www.unb.ca/cic/datasets/ids-2017.html` returned HTTP `200` and links solely to `http://cicresearch.ca/CICDataset/CIC-IDS-2017/`.
- DNS resolved `cicresearch.ca` to `205.174.165.80`, but HTTP, HTTPS, and direct-IP requests all timed out (`URLError <urlopen error timed out>`). Secondary `yorku.ca/research/bccc/` listings route only through `/dataset-request/` forms.
- Per project rules, no unofficial mirrors were used and no CIC-IDS2017 files or metrics were fabricated.

### 4.2 Selective CSE-CIC-IDS2018 Subset (`PARTIALLY RESOLVED`)
- Official documentation (`https://www.unb.ca/cic/datasets/ids-2018.html`, HTTP `200`) and S3 bucket (`https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/`) were reachable.
- Acquired 8 individual PCAP members (streaming ZIP64 extraction into `D:\NetSentinelDatasets\CSE-CIC-IDS2018\pcaps\`) and 2 ML CSVs (into `D:\NetSentinelDatasets\CSE-CIC-IDS2018\ml_csv\`). Checksum manifests are saved in `D:\NetSentinelDatasets\CSE-CIC-IDS2018\pcaps\SHA256SUMS.json` and `D:\NetSentinelDatasets\CSE-CIC-IDS2018\ml_csv\SHA256SUMS.json`.

#### Acquired PCAP Files

| Filename | Official S3 Source Path / Member | Size (Bytes) | Zip CRC-32 | SHA-256 | Extracted Flows / Usage |
| --- | --- | ---: | --- | --- | --- |
| `Thursday-22-02-2018_UCAP172.31.69.28.pcap` | `.../Thursday-22-02-2018/pcap.zip` (`pcap/UCAP172.31.69.28`) | 25,669,632 | `76192213` | `1488978ba2ae7cfc17c0dcb378bd821a6394caf6ae7b5aa097243f9966303f4b` | `3,556` flows (`414` Web Attack `18.218.115.60:80`, `3,142` benign) — Train/Val/Test |
| `Friday-02-03-2018_172.31.69.26a.pcap` | `.../Friday-02-03-2018/pcap.zip` (`pcap/capEC2AMAZ-O4EL3NG-172.31.69.26a`) | 13,122,020 | `3f88396e` | `fba330bc747e822f3951819d4666b00530e236ecd82e3855e5755d3cccbcfad5` | `3,032` pre-attack benign flows (`12:47..13:59 UTC`) — Train/Val/Test & Pipeline benign replay |
| `Friday-02-03-2018_172.31.69.26.pcap` | `.../Friday-02-03-2018/pcap.zip` (`pcap/capEC2AMAZ-O4EL3NG-172.31.69.26`) | 48,385,666 | `0ac8316a` | `ed0b57eac080732e41535b0228b114a7c90a9e4da88faa140621ff8117cbeebd` | `32,155` flows (`29,736` Botnet C2 `18.219.211.138`, `2,419` benign) — Train/Val/Test |
| `Thursday-15-02-2018_UCAP172.31.69.25.pcap` | `.../Thursday-15-02-2018/pcap.zip` (`pcap/UCAP172.31.69.25`) | 189,153,280 | `b5da7f9f` | `5c6f52774e23c91e35cb485f65ad4addff285c8045e740912bd4113fbc7ce3ed` | `57,201` flows (`40,558` `18.219.211.138` GoldenEye + `14,580` `18.217.165.70` Slowloris + `2,063` benign) — Train/Val/Test |
| `Friday-02-03-2018_172.31.69.12.pcap` | `.../Friday-02-03-2018/pcap.zip` (`pcap/capEC2AMAZ-O4EL3NG-172.31.69.12`) | 65,936,253 | `3e7c0d22` | `00e2d2d175de6a93821dd19961c2f00b45c39b48bb1fd2f054843b8785af03fd` | `15,774` flows (`9,978` Botnet C2 `18.219.211.138`, `5,796` benign) — Train/Val/Test |
| `Friday-02-03-2018_172.31.69.29.pcap` | `.../Friday-02-03-2018/pcap.zip` (`pcap/capEC2AMAZ-O4EL3NG-172.31.69.29`) | 76,878,855 | `a4ddcf97` | `799081247a14ea82ccfda77756bc6212f428e59b474b5b18fe688326a7b4a378` | `39,898` flows (`29,801` Botnet C2 `18.219.211.138`, `10,097` benign) — **Held-Out Unseen Victim Host Evaluation** |
| `Thursday-01-03-2018_172.31.69.13_part2.pcap` | `.../Thursday-01-03-2018/pcap.zip` (`pcap/capEC2AMAZ-O4EL3NG-172.31.69.13 part2`) | 36,372,624 | `f8b3ba27` | `48a0ba4955296db31b3241541aaf2f6fc5b3cb2902b9482813834ae62546ebb5` | `50,518` flows (`21` `13.58.225.34`, Infiltration/Nmap window) — Unknown OOD separation & pipeline replay |
| `Wednesday-14-02-2018_UCAP172.31.69.25.pcap` | `.../Wednesday-14-02-2018/pcap.zip` (`pcap/UCAP172.31.69.25`) | 852,795,392 | S3 file download | `008f18cce0ff420ce013eba6d97ae0b974f36028a0707a977f78d4bfd7f48afc` | Bounded `350,000`-packet window yielded `173,186` `18.221.219.4` FTP-BruteForce + `837` benign — Train/Val/Test |

*(All `https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/Original%20Network%20Traffic%20and%20Log%20data/...` URLs are recorded verbatim in `acquisition_batch1.json` and `acquisition_batch2.json`.)*

#### Acquired Processed ML CSV Files

| Filename | Official S3 URL | Size (Bytes) | SHA-256 | L3 Parity Status |
| --- | --- | ---: | --- | --- |
| `Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv` | `https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms/Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv` | 107,842,858 | `b0534c5d7d8b41e03df71c6966c995d116a8ed28e61f377c8b14cdf5d28f4edf` | `supports_canonical_l3_bytes=false` (`l4_payload_only`, missing `src_ip`, `dst_ip`, `src_port`, `flow_id`) |
| `Friday-02-03-2018_TrafficForML_CICFlowMeter.csv` | `https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms/Friday-02-03-2018_TrafficForML_CICFlowMeter.csv` | 352,368,373 | `d96f38e7496aba83475031e6fb8c6fdf1abf6aa1b71325a917798f3c7de93de1` | `supports_canonical_l3_bytes=false` (`l4_payload_only`, missing `src_ip`, `dst_ip`, `src_port`, `flow_id`) |

---

## 5. PCAP-Label Matching & Canonical L3 Data Preparation

### 5.1 CSV vs. PCAP Validation Findings
- Validation outputs (`validation_thu0103_csv.json`, `validation_fri0203_csv.json`) confirm that official CSE-CIC-IDS2018 `TrafficForML_CICFlowMeter.csv` files omit `src_ip`, `dst_ip`, `src_port`, and `flow_id`, record `l4_payload_only` byte totals, leave `src_unique_dst_ports_window` unsupported (`NaN`), and trigger pandas mixed-date ambiguity on `01/03/2018` (`min_timestamp_utc: 2018-01-03T01:00:00+00:00` instead of March 1).
- Because the CSVs lack source/destination IPs and source ports, deterministic 5-tuple CSV-to-PCAP joining via `match_pcap_flows_with_csv_labels()` is not supported on CSE-CIC-IDS2018 CSVs.
- Ground-truth labels were therefore assigned directly during PCAP ingestion in `ReproducibleDatasetPreparer.prepare_from_labeled_pcaps()` via documented CSE-CIC-IDS2018 Table 2 attacker/victim IPs and capture schedules (`label_fn`), while `validation_thu2202_pcap.json` confirmed 28/28 canonical features with `available_l3_live_parity`, `byte_semantics='l3_ip_total'`, `SCHEMA_VERSION='2.0.0'`, and `SCHEMA_HASH='6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a'`.

### 5.2 Prepared Split Funnel (`D:\NetSentinelDatasets\prepared\cse2018_l3_v1\dataset_manifest.json`)

| Pipeline Stage | Count | Notes |
| --- | ---: | --- |
| `raw_rows_ingested` | 173,906 | Extracted across 7 training PCAPs (`Friday-02-03-2018_172.31.69.29.pcap` held out separately) |
| `rejected_during_ingestion` / `invalid_label_rows_removed` / `invalid_feature_rows_removed` | 0 / 0 / 0 | Clean PCAP schema validation |
| `unknown_ood_rows_separated` (`Infiltration`) | 14,820 | Isolated into `unknown_ood.npz` rather than forced into supervised classes |
| `supervised_rows_before_dedup` | 159,086 | — |
| `contradictory_duplicate_groups` / rows removed | 12 groups / 27,828 rows | `drop_all` policy prevented cross-class label collisions (e.g., identical minimal TCP FTP-BruteForce flows colliding with minimal benign flows) |
| `exact_duplicate_rows_removed` | 79,358 | Removed identical feature vectors to prevent train/val/test leakage |
| `unique_supervised_rows_remaining` | 51,900 | Deduplicated canonical L3 feature vectors |
| `dropped_embargo_rows` | 110 | Chronological within-(source_file, class) embargo boundaries |

| Split | Total Rows | `NORMAL` | `DOS_DDOS` | `PORT_SCAN` | `BRUTE_FORCE` | `BOTNET` | `WEB_ATTACK` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `train.npz` | 36,253 | 7,713 | 14,461 | 0 | 51 | 13,889 | 139 |
| `val.npz` | 7,770 | 1,654 | 3,099 | 0 | 11 | 2,976 | 30 |
| `test.npz` | 7,767 | 1,651 | 3,099 | 0 | 11 | 2,976 | 30 |

*Coverage Limitation:* `PORT_SCAN` has zero support in this selective subset (`PORT_SCAN` days in CSE-CIC-IDS2018 were outside this storage/bandwidth subset, and CIC-IDS2017 was unreachable). `BRUTE_FORCE` retained only 73 unique non-colliding flows (`51 / 11 / 11`) because most 1-packet/minimal FTP-BruteForce attempts collapsed as exact duplicates or within the 12 contradictory duplicate groups.

---

## 6. Candidate 003 Training Methodology & Exported Bundle

- **Artifact Directory:** `D:\NetSentinelDatasets\models\v2\candidate_003_cse2018_l3\`
- **Bundle Version:** `2.0.0-cse2018-l3-003` (`created_at_utc: 2026-12-25T12:55:23.662090+00:00`)
- **Resource-Aware Candidate 003 Execution (`training_metadata.json`):**
  - Adapted compute settings for 6.83 GB host RAM: `n_jobs=1`, `search.max_candidates_per_model=2`.
  - Total training time: `373.3204s` (`rf_binary=110.04s`, `xgb_binary=21.73s`, `rf_multiclass=146.32s`, `xgb_multiclass=83.82s`, `isolation_forest=3.78s`, `ood_reference=0.63s`); `peak_python_memory_mb=20.628 MB`.
  - Selected models & calibration:
    - `rf_binary`: `RandomForestClassifier(n_estimators=140, max_depth=24, class_weight="balanced_subsample", n_jobs=1)`, calibrated (`isotonic`, `cv=3`, `fallback_used=false`).
    - `xgb_binary`: `XGBClassifier(n_estimators=200, max_depth=7, learning_rate=0.08, scale_pos_weight=0.2703, tree_method="hist", n_jobs=1)`, calibrated (`sigmoid`, `cv=3`, `fallback_used=false`).
    - `rf_multiclass`: `RandomForestClassifier(n_estimators=200, max_depth=18, class_weight="balanced_subsample", n_jobs=1)`, calibrated (`isotonic`, `cv=3`, `fallback_used=false`).
    - `xgb_multiclass`: `XGBClassifier(n_estimators=200, max_depth=7, learning_rate=0.08, n_jobs=1)`, calibrated (`isotonic`, `cv=3`, `fallback_used=false`).
  - Decision policy (`2.0.0-val-optimized`): `rf_binary_weight=0.5001`, `xgb_binary_weight=0.4999`, `rf_multiclass_weight=0.4607`, `xgb_multiclass_weight=0.5393`, `attack_threshold=0.3`, `multiclass_attack_threshold=0.36`, `review_threshold=0.15`, `category_min_confidence=0.45`, `anomaly_score_threshold=0.5932`, `ood_distance_threshold=25.3961`, `extreme_ood_override_threshold=44.4432`.

### Exported Bundle Files & SHA-256 Checksums (`manifest.json`)

| File | Size (Bytes) | Verified SHA-256 |
| --- | ---: | --- |
| `rf_binary.joblib` | 1,014,789 | `2f9228818b28da704721795b984052fdf1eea7583d23cc519aa12a812bf84107` |
| `xgb_binary.joblib` | 147,892 | `6208d3b98313a227dc4fc00fff2ff58fffc8d980e055f69a7425a208d196a2e1` |
| `rf_multiclass.joblib` | 1,857,131 | `f82dfedb49e79065ac85e289562e89136b1574b62ba8276bdf85bd7e1ea302c4` |
| `xgb_multiclass.joblib` | 558,218 | `75aa6ef6c1a65be30e6dfba9d9e3f8a4bb61c6d81f81fdc99a31e0b628b46765` |
| `isolation_forest.joblib` | 1,934,233 | `d142c30fb1e9cb6c122813772854fbb83b7ba8350c7aee15e4228bbb836b14e3` |
| `ood_stats.json` | 13,339 | `e2ff5cdd2d76f8097b24fca893637773282e9154be9bcf01a0399d5b99627e4a` |

*(Supporting bundle metadata/reports present alongside models: `manifest.json` `7,545 B`, `preprocessing_metadata.json` `5,543 B`, `ood_reference_metadata.json` `1,799 B`, `calibration_report.json` `57,943 B`, `evaluation_report.json` `84,949 B`, `training_metadata.json` `77,600 B`, `run_summary.json` `172,280 B`, `threshold_sweep.json` `23,366 B`, `host_disjoint_botnet_eval.json` `39,134 B`, `real_pipeline_inference.json` `50,478 B`.)*

---

## 7. Actual Evaluation Metrics

### 7.1 Held-Out Chronological Test Split (`n = 7,767`, `evaluation_report.json`)

| Model Slot | Threshold | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC | Brier | ECE | Confusion Matrix |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `rf_binary` | 0.30 | 0.9979 | 0.9972 | 0.9975 | 0.0079 | 0.9996 | 0.9999 | 0.0065 | 0.0100 | `[[1638, 13], [17, 6099]]` |
| `xgb_binary` | 0.30 | 0.9984 | 0.9972 | 0.9978 | 0.0061 | 0.9995 | 0.9999 | 0.0049 | 0.0085 | `[[1641, 10], [17, 6099]]` |
| `weighted_binary_ensemble` | 0.30 | 0.9982 | 0.9972 | 0.9977 | 0.0067 | 0.9997 | 0.9999 | 0.0053 | 0.0091 | `[[1640, 11], [17, 6099]]` |

- **Multiclass Models (`test`, `PORT_SCAN` support = `0`):**
  - `rf_multiclass`: accuracy `0.9766`, macro F1 `0.8811`.
  - `xgb_multiclass`: accuracy `0.9784`, macro F1 `0.9575` (`WEB_ATTACK` R=`0.9667`, F1=`0.9831`).
  - `weighted_multiclass_ensemble`: accuracy `0.9777`, macro F1 `0.9384`, weighted F1 `0.9780`.
  - Per-class breakdown (`weighted_multiclass_ensemble`):
    - `NORMAL` (`support=1,651`): Precision=`0.9065`, Recall=`0.9982`, F1=`0.9501`
    - `DOS_DDOS` (`support=3,099`): Precision=`1.0000`, Recall=`0.9500`, F1=`0.9744`
    - `PORT_SCAN` (`support=0`): Precision=`None`, Recall=`None`, F1=`None` (absent from subset)
    - `BRUTE_FORCE` (`support=11`): Precision=`0.7857`, Recall=`1.0000`, F1=`0.8800`
    - `BOTNET` (`support=2,976`): Precision=`1.0000`, Recall=`0.9970`, F1=`0.9985`
    - `WEB_ATTACK` (`support=30`): Precision=`1.0000`, Recall=`0.8000`, F1=`0.8889`
  - Multiclass Confusion Matrix (`rows=true, cols=pred` in order `[NORMAL, DOS_DDOS, PORT_SCAN, BRUTE_FORCE, BOTNET, WEB_ATTACK]`):
    - `NORMAL`: `[1648, 0, 0, 3, 0, 0]`
    - `DOS_DDOS`: `[155, 2944, 0, 0, 0, 0]`
    - `PORT_SCAN`: `[0, 0, 0, 0, 0, 0]`
    - `BRUTE_FORCE`: `[0, 0, 0, 11, 0, 0]`
    - `BOTNET`: `[9, 0, 0, 0, 2967, 0]`
    - `WEB_ATTACK`: `[6, 0, 0, 0, 0, 24]`
- **Isolation Forest:** benign rate=`0.0170`, attack rate=`0.0556`, ROC-AUC=`0.9564`.
- **Decision Engine (`DE_OPS`):** benign total=`1,068`, `benign_flagged_malicious_fpr=0.0056`, `attack_confirmed_malicious_recall=0.9886`, `attack_confirmed_precision=0.9985`.
- **Inference Latency:** `n_samples=7,767`, `total_ms=1860.03`, `ms_per_flow=0.2395`, `flows_per_sec=4,175.75`.

### 7.2 Unseen Host-Disjoint BOTNET Evaluation (`Friday-02-03-2018_172.31.69.29.pcap`, `n = 39,898`)

Evaluated completely outside the training/validation/test hosts (`host_disjoint_botnet_eval.json`):

- **Binary Ensemble (`thr=0.30`):** Precision=`0.9991`, Recall=`0.4994`, F1=`0.6660`, FPR=`0.0013` (`[[10084, 13], [14917, 14884]]`), ROC-AUC=`0.8894`, PR-AUC=`0.9642`. (`xgb_binary` alone: Precision=`0.9993`, Recall=`0.4994`, FPR=`0.0011`, ROC-AUC=`0.9298`, PR-AUC=`0.9763`).
- **Multiclass Ensemble:** `NORMAL` (`support=10,097`, Precision=`0.4034`, Recall=`0.9990`), `BOTNET` (`support=29,801`, Precision=`1.0000`, Recall=`0.4994`, F1=`0.6661`).
- **Decision Engine (`DE_OPS`):** `benign_flagged_malicious_fpr=0.0` (`0 / 1,265`), `attack_confirmed_precision=1.0`, `attack_category_accuracy_given_malicious=0.9995`. Latency=`0.2214 ms/flow` (`4,516.61 flows/s`).
- **Root-Cause Investigation of BOTNET Recall Gap:** Detailed inspection confirmed `14,884 / 14,884` (`100%`) of forward victim-initiated `172.31.69.29 -> 18.219.211.138:8080` C2 flows were detected as `BOTNET`. The `14,917` missed flows consisted of `14,884` unidirectional trailing 1-packet FIN/ACK fragments initiated from `18.219.211.138` after flow timeout (`zero_bwd=14,884`) plus `33` trailing `.29` fragments. Detection on active victim-host C2 traffic is complete, while post-timeout reverse orphan fragments remain an architectural limitation unless idle timeout / bidirectional session stitching is extended.

---

## 8. `ModelManager` Validation & Real `NetSentinelPipeline` Inference (`real_pipeline_inference.json`)

The exported bundle (`D:\NetSentinelDatasets\models\v2\candidate_003_cse2018_l3`) loaded cleanly via `ModelManager.load_bundle(..., verify_checksums=True, strict_feature_parity=True)` and ran live-contract replay through `NetSentinelPipeline`:

| PCAP Replay Scenario | Flows Replayed | `ml_available` | Parity Status | Verdict Distribution | Attack Categories | Alerts Generated | Notes |
| --- | ---: | --- | --- | --- | --- | ---: | --- |
| `real_preattack_benign_26a` | 60 | `true` | `l3_ip_total_aligned` | `NORMAL: 43`, `UNCERTAIN_REVIEW: 4`, `UNUSUAL_BEHAVIOUR: 3`, `UNKNOWN_OOD: 10` | `NONE: 60` | 4 | Zero false attack confirmations (`MALICIOUS=0`); OOD/unusual flows never labeled attacks; `identity_source=unverified_midstream_fallback` preserved. |
| `real_unseen_host_botnet_29` | 100 | `true` | `l3_ip_total_aligned` | `MALICIOUS: 100` | `BOTNET: 100` | 1 | Forward C2 flows on unseen host deduplicated cleanly into 1 explainable `BOTNET` incident alert. |
| `real_web_attack_28` | 100 | `true` | `l3_ip_total_aligned` | `MALICIOUS: 52`, `UNCERTAIN_REVIEW: 1`, `NORMAL: 47` | `WEB_ATTACK: 51`, `UNKNOWN_ATTACK: 2`, `NONE: 47` | 6 | Detected Brute-Force Web flows (`51` `WEB_ATTACK`, `2` `UNKNOWN_ATTACK`). |
| `real_dos_goldeneye_25` | 100 | `true` | `l3_ip_total_aligned` | `MALICIOUS: 100` | `DOS_DDOS: 100` | 9 | Classified GoldenEye flows accurately as `DOS_DDOS`. |
| `real_infiltration_part2_13` | 50 | `true` | `l3_ip_total_aligned` | `UNUSUAL_BEHAVIOUR: 17`, `UNCERTAIN_REVIEW: 17`, `NORMAL: 15`, `UNKNOWN_OOD: 1` | `NONE: 50` | 17 | Never falsely forced unseen `Infiltration` traffic into a known attack class. |

---

## 9. Verification & Tests Executed

All automated checks below were run **after the final code and test edits** on `feature/martin-resource-aware-training`:

| Check / Command | Scope & Fixture Type | Exact Result |
| --- | --- | --- |
| `.\.venv\Scripts\pytest.exe tests/test_feature_engineering.py -q` | Feature engineering, raw-vs-Scapy PCAP parity & `label_fn` (synthetic PCAP fixtures + real code paths) | **7 passed** in `2.06s` |
| `.\.venv\Scripts\pytest.exe -q` | Complete repository test suite (144 unit, M1–M6, dashboard, collector, pipeline, provisioning, model manager, and exporter tests — synthetic fixtures) | **144 passed, 1 warning** (`IsolationForest max_samples`) in `176.25s` |
| `.\.venv\Scripts\python.exe -m pip check` | Python environment dependency consistency | **No broken requirements found** (exit `0`) |
| `.\.venv\Scripts\python.exe -c "import data_pipeline; import detection; import agent, training, dashboard, dashboard.app; print('IMPORTS_OK')"` | Circular-import & app startup sanity check | **`IMPORTS_OK`** (exit `0`) |
| Real-model bundle load & PCAP pipeline replay (`D:\NetSentinelDatasets\CSE-CIC-IDS2018\...`) | Actual CSE-CIC-IDS2018 PCAPs -> `ReproducibleDatasetPreparer` -> Candidate 003 bundle -> `ModelManager` -> `NetSentinelPipeline` | Verified (`eval` `n=7,767`, host-disjoint `.29` `n=39,898`, 5 pipeline scenarios `410` flows total) |

*(Note: Live NIC capture on a physical adapter with real attack traffic was not run during M6 training; live collector tests inside `test_network_collector.py` use mocked/virtual capture fixtures.)*

---

## 10. Remaining Blockers

1. **Official CIC-IDS2017 Server Unavailability (`NOT RESOLVED`):** `http://cicresearch.ca/CICDataset/CIC-IDS-2017/` (`205.174.165.80`) timed out during M6; `yorku.ca` requires manual dataset approval. Until official CIC-IDS2017 PCAPs are supplied, real CIC-IDS2017 training and cross-dataset `2017 <-> 2018` validation remain **NOT VERIFIED**.
2. **`PORT_SCAN` Missing in Acquired 2018 Subset (`PARTIALLY RESOLVED`):** Acquired subset covered `NORMAL`, `DOS_DDOS`, `BRUTE_FORCE`, `BOTNET`, `WEB_ATTACK`, and `Infiltration` (`UNKNOWN_OOD`), leaving `PORT_SCAN` support at `0`. Acquiring a port-scan / Nmap-heavy PCAP day from official CIC sources is needed for 6/6 class coverage.
3. **Minimal `BRUTE_FORCE` Uniqueness (`PARTIALLY RESOLVED`):** Only `73` unique non-colliding flows (`51 / 11 / 11`) survived exact deduplication and the `12` contradictory duplicate groups from the bounded `Wednesday-14-02-2018` FTP-BruteForce slice.
4. **Reverse Post-Timeout Flow Fragments:** Unidirectional 1-packet trailing FIN/ACK fragments initiated by the external server (`14,884` on `.29.pcap`) lack bidirectional initiator features and are missed by flow-level classification unless stitched via longer flow timeouts or stateful session tracking.
