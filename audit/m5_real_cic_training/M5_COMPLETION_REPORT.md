# NetSentinel AI 2.0 — M5: Real CIC Data Acquisition, Training & Model Validation Report

**Repository:** `Walterwhite10151/NetSentinelAI`  
**Branch:** `feature/martin-cic-real-training`  
**Baseline Branch (M4):** `origin/feature/martin-real-ml-training` (`9ee82d16f7700e5eae700b72a6b4d0d2fee5a532`)  
**Main Branch:** `main` (`7095b0f71714832cfb02b795c801f24abb4d3158` — untouched, no merge, no PR)  
**Environment:** Windows (`win32`), Python `3.14.5` (`.venv`), `pytest 9.2.0`, `scapy` installed  
**Host Compute & Storage:** `CPU_LOGICAL = 12`, `RAM_TOTAL = 6.83 GB` (`0.72–0.83 GB` free physical RAM), `C:\` free space `4.05–4.09 GB` / `114.36 GB`, `D:\` free space `322.30 GB` / `361.33 GB`, `aws` CLI absent  
**Canonical Schema:** `v2.0.0` (`CANONICAL_SCHEMA_HASH = 6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`, 28 features, 6 classes, `CANONICAL_BYTE_SEMANTICS = "l3_ip_total"`)

---

## 1. Branch & Commit Summary

- **Starting Baseline Commit SHA (`origin/feature/martin-real-ml-training`):** `9ee82d16f7700e5eae700b72a6b4d0d2fee5a532`
- **M5 Code & Test Commit SHA:** `5bf192068264862fbe176aec573cfa53ef3c27c4`
- **Report Commit SHA:** Committed atop `5bf192068264862fbe176aec573cfa53ef3c27c4` on `feature/martin-cic-real-training` and verified against `origin/feature/martin-cic-real-training`.
- **Untouched State:** `main` (`7095b0f71714832cfb02b795c801f24abb4d3158`), `feature/martin-real-ml-training`, and pre-existing untracked `audit/` folders (`audit/ayush_branch_review/`, `audit/independent_takeover_review/`, `audit/second_independent_review/`) remain untouched. Gitignored `datasets/` layout initialized cleanly (`datasets/PROVISIONING_README.md`, empty subdirs) with `git status` clean.

---

## 2. Dataset Acquisition Status

- **CIC-IDS2017 Acquisition:** **`NOT RESOLVED`**
  - **Probed Endpoints (`scripts\provision_datasets.py --probe-sources`):**
    - `https://www.unb.ca/cic/datasets/ids-2017.html` -> HTTP `200` (reachable)
    - `http://cicresearch.ca/CICDataset/CIC-IDS-2017/` (and `/Dataset/CIC-IDS-2017/`) -> **`URLError: <urlopen error timed out>`** (official UNB download host timed out; unofficial mirrors were NOT used per policy)
  - **Storage Constraint:** Workspace drive `C:\` has only `4.05–4.09 GB` free (`datasets/cic_ids2017/pcaps/` requires `>= 55 GB`; `C:\` cannot store raw CIC-IDS2017 PCAPs).
- **CSE-CIC-IDS2018 Acquisition:** **`NOT RESOLVED`**
  - **Probed Official AWS Open Data Endpoint:** `https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/` -> HTTP `200` (reachable, contains two prefixes):
    1. `Processed Traffic Data for ML Algorithms/` (10 CSVs): **6.41 GB** total (`l4_payload_only`, unsuitable for canonical `l3_ip_total` live-parity training; individual files range `102.85 MB` to `3,867.08 MB`, total `6.41 GB > 4.05 GB` free on `C:\`).
    2. `Original Network Traffic and Log data/` (10 daily folders of `pcap.zip` / `pcap.rar` + `logs.zip`): **446.34 GB** compressed total (`36.75 GB` to `56.36 GB` per single compressed day) — exceeds **both** `C:\` (`4.05 GB` free) and `D:\` (`322.30 GB` free).
- **UNSW-NB15 Substitution:** Explicitly blocked (`validate_requested_dataset_id("unsw_nb15_split_csv")` raises `ValueError`).

---

## 3. Source URLs, Expected Directory Structure & Provenance

Initialized outside Git in `.gitignore`d `datasets/` (`.\.venv\Scripts\python.exe scripts\provision_datasets.py --init-layout`):

- **CIC-IDS2017 Raw PCAPs (`cic_ids2017_pcap`, `l3_ip_total`):**
  - Official landing URL: `https://www.unb.ca/cic/datasets/ids-2017.html` (archive host `http://cicresearch.ca/CICDataset/CIC-IDS-2017/`)
  - Target directory: `datasets/cic_ids2017/pcaps/`
  - Expected files: `Monday-WorkingHours.pcap`, `Tuesday-WorkingHours.pcap`, `Wednesday-WorkingHours.pcap` (or `Wednesday-workingHours.pcap`), `Thursday-WorkingHours.pcap`, `Friday-WorkingHours.pcap`
- **CIC-IDS2017 TrafficLabelling CSVs (`cic_ids2017_traffic_labelling`, ground-truth 5-tuple + timestamps):**
  - Official landing URL: `https://www.unb.ca/cic/datasets/ids-2017.html` (`GeneratedLabelledFlows.zip`)
  - Target directory: `datasets/cic_ids2017/traffic_labelling_csv/`
  - Expected files: All 8 `*.pcap_ISCX.csv` daily profiles
- **CSE-CIC-IDS2018 Raw PCAPs (`cse_cic_ids2018_pcap`, `l3_ip_total`):**
  - Official URLs: `https://www.unb.ca/cic/datasets/ids-2018.html`, `https://registry.opendata.aws/cse-cic-ids2018/`, `s3://cse-cic-ids2018/Original Network Traffic and Log data/` (`ca-central-1`, **446.34 GB**)
  - Target directory: `datasets/cse_cic_ids2018/pcaps/`
- **CSE-CIC-IDS2018 Processed CSVs (`cse_cic_ids2018_csv`, `l4_payload_only`):**
  - Official URLs: `s3://cse-cic-ids2018/Processed Traffic Data for ML Algorithms/` (**6.41 GB**, 10 daily CSVs including `Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv`)
  - Target directory: `datasets/cse_cic_ids2018/ml_csv/`

---

## 4. Checksums & Integrity Verification

- **Real CIC Dataset File Checksums:** **`NOT VERIFIED`** (no genuine CIC files acquired locally).
- **Pre-Flight Storage, RAM & Integrity Tooling (`RESOLVED` in code/tests):**
  - Added `StorageBudgetCheck`, `check_storage_and_memory_budget()`, `inspect_cse_cic_ids2018_s3_objects()`, and `probe_official_dataset_sources()` in `training/dataset_provisioning.py` + `--check-storage` / `--probe-sources` flags in `scripts/provision_datasets.py`.
  - Refuses unsafe automated downloads before filling local disk (`C:\` `4.05 GB` free `< 55.0 GB` / `< 7.0 GB` / `< 460.0 GB`), and warns that `6.83 GB` physical RAM (`0.83 GB` free) requires bounded/chunked processing.

---

## 5. Label-to-PCAP Matching Compatibility & Statistics

- **Implementation Status:** **`RESOLVED`** (strict non-silent ambiguous flow handling implemented and regression-tested on synthetic Scapy PCAP + TrafficLabelling CSV fixtures; **`NOT VERIFIED`** on real CIC-IDS2017 PCAPs due to timeout on `cicresearch.ca` and storage shortage).
- **Upgrades Implemented (`training/dataset_preparer.py` -> `match_pcap_flows_with_csv_labels()`, `training/dataset_validator.py` -> `validate_pcap_csv_label_compatibility()`, `scripts/validate_dataset.py --compare-csv`):**
  - Matches bidirectional 5-tuples `(src_ip, src_port, dst_ip, dst_port, protocol)` with direction tracking (`forward_direction_matches`, `reverse_direction_matches`) and closest-timestamp selection within `max_time_delta_sec`.
  - **Refuses silent ambiguous assignment:** When candidate CSV rows within `ambiguous_window_sec` (default `2.0s`) or untimed candidate sets normalize to `> 1` distinct label (e.g. `BENIGN` vs `Bot` on the same 5-tuple/time), routes the flow explicitly to `ambiguous_label = "UNKNOWN"` and increments `ambiguous_matches`.
  - Measures and reports:
    - `total_labeled_records`
    - `total_flows` (PCAP-extracted)
    - `matched_flows`
    - `unmatched_flows` and `unmatched_csv_records`
    - `ambiguous_matches`
    - `duplicate_matches` (`duplicate_csv_candidate_matches` + `duplicate_csv_row_reuses`)
    - `time_delta_stats_sec` (`min`, `median`, `mean`, `p95`, `max`)
    - `canonical_class_distribution_after_matching`
- **Synthetic PCAP-CSV Compatibility Verification (`test_pcap_csv_matcher_refuses_silent_ambiguous_assignment_and_tracks_stats`):**
  - `7` CSV records vs `4` PCAP flows -> `2` unambiguous matches (`1` forward `BENIGN`, `1` reverse `DDoS` with agreeing duplicate), `1` conflicted `BENIGN`/`Bot` match routed cleanly to `UNKNOWN` (`ambiguous_matches == 1`), `1` out-of-window unmatched flow routed to `UNKNOWN`, `5` `unmatched_csv_records`, zero fabricated/silent guesses.

---

## 6. Training Methodology & Actual Evaluation Metrics

- **Real CIC Training Run:** **`NOT RESOLVED`** (blocked on missing CIC-IDS2017 PCAPs/CSVs and insufficient `C:\` disk space / low `0.72–0.83 GB` free RAM).
- **Actual CIC Evaluation Metrics:** **`NOT VERIFIED`** (no genuine CIC-IDS2017 / CSE-CIC-IDS2018 models trained locally; no synthetic metrics substituted as real benchmark evaluation).
- **Known Historical Bottlenecks Preserved Unmasked:** CIC-IDS2017 `BOTNET` (`F1 = 0.0000` in reported baseline) and CSE-CIC-IDS2018 cross-dataset `F1 = 0.1121`, `FPR ≈ 24.06%` remain unresolved until real L3 PCAP training & evaluation can run on provisioned storage/compute.

---

## 7. Model Artifact Paths, ModelManager Validation & End-to-End Inference

- **Real Trained CIC Model Artifacts:** **None on disk** (`models/v2/candidate_001..003` absent; real-bundle validation = **`NOT VERIFIED`**).
- **Pipeline Compatibility Readiness (`RESOLVED` on synthetic + multi-PCAP L3 fixtures):** Verified in `tests/test_m4_dataset_provisioning_and_training.py` and `tests/test_training_pipeline.py` that `ReproducibleDatasetPreparer.prepare_from_labeled_pcaps(..., require_l3_byte_parity=True)` -> `TrainingPipeline(Candidate 003 config, require_l3_byte_parity=True)` -> `export_model_bundle()` -> `ModelManager.load_bundle(..., strict_feature_parity=True)` -> `NetSentinelPipeline(..., strict_feature_parity=True)` -> `DecisionEngine` runs end-to-end with `l3_ip_total_aligned` status.

---

## 8. Tests & Commands Executed (Post-Final-Edit Exact Results)

1. **Focused M5 + M4 Suite (`tests\test_m5_pcap_matching_and_budget.py`, `tests\test_m4_dataset_provisioning_and_training.py`):**
   - Command: `.\.venv\Scripts\pytest.exe tests\test_m5_pcap_matching_and_budget.py tests\test_m4_dataset_provisioning_and_training.py -v --tb=short`
   - Result: **6 passed in 6.73s** (0 failed, 0 skipped; 1 `scikit-learn` `IsolationForest` `max_samples` warning on the 13-sample synthetic fixture train split).
2. **Provisioning Layout & Storage/RAM Check CLI:**
   - Command: `.\.venv\Scripts\python.exe scripts\provision_datasets.py --init-layout --check-storage`
   - Result: Exit code `0`; initialized `datasets\PROVISIONING_README.md` (gitignored); confirmed `free_disk_gb = 4.05` on `C:\` (`cic_ids2017_pcap` requires `55.0 GB` -> `disk_sufficient: false`, `cse_cic_ids2018_csv` requires `7.0 GB` -> `disk_sufficient: false`, `cse_cic_ids2018_pcap` requires `460.0 GB` -> `disk_sufficient: false`; host RAM `6.83 GB` total / `0.83 GB` free).
3. **Official Source Reachability Probe CLI (`BypassSandbox: true`):**
   - Command: `.\.venv\Scripts\python.exe scripts\provision_datasets.py --probe-sources`
   - Result: Exit code `0`; `cic_ids2017_landing` (`200`), `cic_ids2017_download_host` (`URLError: <urlopen error timed out>`), `cse_cic_ids2018_s3_root` (`200`).
4. **Full Repository Test Suite:**
   - Command: `.\.venv\Scripts\pytest.exe -q`
   - Result: **142 passed in 83.11s** (0 failed, 0 skipped across all 30 test modules).
5. **Dependency Check (`.\.venv\Scripts\python.exe -m pip check`):** `No broken requirements found.` (exit code `0`).
6. **Module Import Verification:** `M5_IMPORTS_OK` (exit code `0`).

---

## 9. Remaining Blockers

1. **UNB `cicresearch.ca` Official Download Host Timeout (`NOT RESOLVED`):** Download `CIC-IDS-2017` PCAPs (`Monday..Friday-WorkingHours.pcap`) + `GeneratedLabelledFlows.zip` from `https://www.unb.ca/cic/datasets/ids-2017.html` from an unblocked/institutional network or browser session.
2. **Insufficient Local Workspace Storage & RAM (`NOT RESOLVED`):** `C:\` has `~4.05 GB` free and host RAM is `6.83 GB` (`< 1 GB` free). Provision external/high-capacity storage (`>= 60 GB` free for CIC-IDS2017 PCAPs + TrafficLabelling; `>= 460 GB` free for full CSE-CIC-IDS2018 PCAPs, or store under `D:\NetSentinel_datasets` via `--datasets-root`) on a `>= 16 GB` RAM training machine, run:
   - `.\.venv\Scripts\python.exe scripts\provision_datasets.py --ingest-local <paths...> --dataset cic_ids2017_pcap --datasets-root D:\NetSentinel_datasets`
   - `.\.venv\Scripts\python.exe scripts\validate_dataset.py D:\NetSentinel_datasets\cic_ids2017\pcaps\Friday-WorkingHours.pcap --compare-csv D:\NetSentinel_datasets\cic_ids2017\traffic_labelling_csv\Friday-WorkingHours-Morning.pcap_ISCX.csv --output-json audit\m5_real_cic_training\friday_compat.json`
   - Prepare L3 splits with `ReproducibleDatasetPreparer.prepare_from_labeled_pcaps(..., require_l3_byte_parity=True)`, train Candidate 003 with `--require-l3-parity`, and validate real exported bundles through `ModelManager.load_bundle()` + `NetSentinelPipeline`.

---

## 10. Overall M5 Status

- **Dataset Acquisition & Integrity Verification on Real CIC Data:** **`NOT RESOLVED`** (blocked by UNB `http://cicresearch.ca` timeout and `4.05 GB` free disk on `C:\`; CSE-CIC-IDS2018 `446.34 GB` PCAPs exceed both `C:\` and `D:\` capacity)
- **Label-to-PCAP Compatibility Infrastructure & Ambiguous-Match Prevention:** **`RESOLVED`** (implementation & regression tests; **`NOT VERIFIED`** on real CIC PCAPs)
- **Real CIC Model Training, Evaluation & Exported Bundle Verification:** **`NOT VERIFIED`** (blocked on missing real CIC datasets)
