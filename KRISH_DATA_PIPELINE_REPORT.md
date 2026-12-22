# NETSENTINEL AI 2.0 — Krish's Data Engineering & Preprocessing Completion Report

**Author:** Krish (Dataset Engineering, Feature Engineering & Preprocessing)  
**Git Branch:** `feature/krish-data-pipeline` (base commit `68c7454`)  
**Schema Version:** `2.0.0` (`CANONICAL_SCHEMA_HASH = 6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`)  
**Date:** 2026-12-22

---

## 1. Executive Summary

The complete dataset engineering, feature engineering, preprocessing, data validation, splitting, distribution-monitoring, and OOD reference-statistics layer (`data_pipeline/`) has been implemented locally on `feature/krish-data-pipeline` with zero modifications to Martin's `detection/`, Vivek's `agent/`, shared contracts, or existing tests.

| Area | Status | Notes |
|---|---|---|
| Dataset Research & Selection | **VERIFIED** | `DATASET_SELECTION_REPORT.md` comparing CIC-IDS2017, CSE-CIC-IDS2018, UNSW-NB15. |
| Canonical 28-Feature Compatibility Audit | **VERIFIED** | `FEATURE_COMPATIBILITY_MATRIX.md` auditing `FEATURE_SCHEMA.md`, `detection/schema.py`, `detection/contracts.py`, and merged `agent/` collector. |
| Chunked CSV Ingestion Engine | **VERIFIED** | Unit-tested on valid, dirty, duplicate, repeated-header, malformed, missing-col, and empty CSV fixtures. |
| 6-Class Label Normalization | **VERIFIED** | Handles case, whitespace, cp1252/UTF-8 dash variants; unknown labels never silently become `NORMAL`. |
| Deterministic Feature Engineering | **VERIFIED** | Exact `RawNetworkFlow` parity, recomputed rates & byte `down_up_ratio`, 60s rolling `src_unique_dst_ports_window`, PCAP-replay adapter hook. |
| Train-Only Preprocessing Pipeline | **VERIFIED** | Leak-free `fit()`/`transform_matrix()`, `PreprocessorProtocol` → `ProcessedFlowBatch`, portable JSON bundle w/ SHA-256. |
| Leak-Resistant Dataset Splitting | **VERIFIED** | Stratified, time-based (w/ embargo), group-based, and session-aware splitters. |
| Data Quality & Distribution Monitoring | **VERIFIED** | Pure-NumPy PSI, two-sample KS, moment shifts, quantile drift, missingness, bounds, unseen protocols + non-attack disclaimer. |
| Versioned OOD Reference Statistics | **VERIFIED** | Exact `OODReferenceStats.from_dict()` JSON format + SHA-256 metadata + deviating-feature lookup. |
| CLI Scripts & End-to-End Synthetic Demo | **VERIFIED** | `inspect_dataset.py`, `prepare_dataset.py`, `validate_dataset.py`, `demo_preprocessing_pipeline.py`. |
| New Data-Pipeline Pytest Suite | **VERIFIED** | All 25 new data-pipeline tests pass inside `.venv` (Python 3.12.10, Pandas 3.1.2, XGBoost 3.5.0, SHAP 0.54.1), including `DetectionEngine` and `OODReferenceStats.from_dict()` integration. |
| Full `DetectionEngine` / Existing Test Suite | **VERIFIED** | Complete `.venv` pytest suite passed: **`67 passed in 5.04s`** (0 failed, 0 skipped). |
| Real-Dataset Validation (CIC-IDS2017/2018) | **NOT VERIFIED** | No real datasets downloaded or present locally; verified on clearly labelled synthetic fixtures only. |
| PCAP Replay Adapter Runtime | **NOT VERIFIED** | Wraps Vivek's merged `agent.flow_aggregator.FlowAggregator`; not yet executed against a real `.pcap` capture file. |

---

## 2. Dataset Selection Summary

- **Primary Training Dataset:** **CIC-IDS2017** (raw PCAP replay preferred for exact L3 IP-layer parity; `TrafficLabelling` CSVs preferred over `MachineLearningCSV` for tabular fallback because they retain `Source IP`, `Destination Port`, and `Timestamp`).
- **Secondary External Validation Dataset:** **CSE-CIC-IDS2018** (cross-year/cross-topology generalization; note most ML CSVs omit IPs and `PORT_SCAN`).
- **UNSW-NB15:** Excluded from primary/secondary supervised CSV training due to **11 missing canonical features (raw 4-file CSVs) / 12 (pre-split CSVs)** and incompatible attack taxonomy; recommended only via PCAP replay as an OOD stress test.
- **Disk Space Check:** `C:\` `59.63 GB` free / `223.69 GB` total; `D:\` `205.92 GB` free / `224.61 GB` total. No large datasets were downloaded automatically.

---

## 3. Feature Compatibility Audit Highlights

Audited against merged `agent/platform_adapter.py`, `agent/flow_aggregator.py`, `agent/window_aggregator.py`, `detection/schema.py`, `detection/contracts.py`, and `FEATURE_SCHEMA.md`:
- **Byte semantics:** `agent/platform_adapter.py` matches `FEATURE_SCHEMA.md` (`L3 + L4 + payload`, excluding L2 Ethernet, clamped `[0, 65535]`). CIC CSVs measure **L4 payload bytes only** — flagged explicitly via `byte_semantics="l4_payload_only"`.
- **`down_up_ratio`:** CICFlowMeter's packet-based `Down/Up Ratio` is **ignored** and always recomputed as `clip(total_bwd_bytes / max(total_fwd_bytes, 1.0), 0.0, 1000.0)`.
- **`src_unique_dst_ports_window`:** Matches `WindowAggregator` (60s rolling per-`src_ip`, forward TCP/UDP only). Reconstructed on timestamped CSVs with `src_ip`/`dst_port`/`timestamp`; marked `UNSUPPORTED` (left `NaN`, never fabricated) when absent.
- **Bounds:** `FEATURE_SCHEMA.md` and `detection/schema.py` are synchronized (`86,400,000.0` ms max duration, etc.).
- **Documentation inconsistency noted (not modified):** Repo docs (`PROJECT_ARCHITECTURE.md`, `FEATURE_SCHEMA.md`, `INTEGRATION_CONTRACT.md`, `README.md`) still list Divy as Layer 2 and Krish as Layer 5; active assignment swaps those roles.

---

## 4. Implemented Modules (`data_pipeline/`)

- [data_pipeline/config.py](file:///d:/GROUP%20PROJECT/NetSentinelAI/data_pipeline/config.py) — Frozen config dataclasses & JSON round-trip with explicit policies.
- [data_pipeline/_schema_bridge.py](file:///d:/GROUP%20PROJECT/NetSentinelAI/data_pipeline/_schema_bridge.py) — Zero-duplication bridge importing directly from `detection.schema` / `detection.contracts`, falling back to direct file loading ONLY if `detection/__init__.py` fails on optional `shap`/`xgboost`.
- [data_pipeline/dataset_registry.py](file:///d:/GROUP%20PROJECT/NetSentinelAI/data_pipeline/dataset_registry.py) — Profiles for CIC-IDS2017 (`TrafficLabelling` & `MachineLearningCSV`), CSE-CIC-IDS2018, UNSW-NB15 (`raw` & `split`), `canonical_csv`, and `pcap_replay`.
- [data_pipeline/ingestion.py](file:///d:/GROUP%20PROJECT/NetSentinelAI/data_pipeline/ingestion.py) — Chunked `CSVIngestionEngine` with encoding fallback, column normalization, repeated-header detection, malformed-row capture, compact blake2b duplicate tracking, timestamp parsing, original-label preservation, and `IngestionReport`.
- [data_pipeline/label_mapping.py](file:///d:/GROUP%20PROJECT/NetSentinelAI/data_pipeline/label_mapping.py) — `LabelNormalizer` mapping into the 6 canonical `AttackCategory` classes, handling cp1252/UTF-8 dashes, keeping out-of-taxonomy labels as `UNKNOWN` (never `NORMAL`).
- [data_pipeline/feature_engineering.py](file:///d:/GROUP%20PROJECT/NetSentinelAI/data_pipeline/feature_engineering.py) — `FeatureEngineer`, `RollingDstPortWindow`, `raw_flow_to_canonical_dict`, and `extract_raw_flows_from_pcap` adapter using Vivek's `agent.flow_aggregator.FlowAggregator`.
- [data_pipeline/data_validation.py](file:///d:/GROUP%20PROJECT/NetSentinelAI/data_pipeline/data_validation.py) — Matrix validation & cross-feature structural consistency checks reusing `validate_row_bounds`.
- [data_pipeline/preprocessing.py](file:///d:/GROUP%20PROJECT/NetSentinelAI/data_pipeline/preprocessing.py) — `FlowPreprocessor` implementing `PreprocessorProtocol`, train-only `fit()`, explicit `NaN`/`inf`/bounds policies, opt-in `log1p` & scaling (`none` default), safe empty-batch handling, and SHA-256 JSON bundle persistence.
- [data_pipeline/dataset_splitting.py](file:///d:/GROUP%20PROJECT/NetSentinelAI/data_pipeline/dataset_splitting.py) — `DatasetSplitter` supporting `stratified`, `time_based` (with row/time embargo), `group_based`, and `session_aware`.
- [data_pipeline/distribution_monitor.py](file:///d:/GROUP%20PROJECT/NetSentinelAI/data_pipeline/distribution_monitor.py) — Pure-NumPy `DataQualityMonitor` & `ReferenceDistribution` (PSI, KS statistic + asymptotic p-value, mean z-shift, variance ratio, quantile deltas, missingness, out-of-range, unseen protocols, non-attack disclaimer).
- [data_pipeline/ood_reference.py](file:///d:/GROUP%20PROJECT/NetSentinelAI/data_pipeline/ood_reference.py) — Versioned `OODReferenceArtifact` emitting Martin-compatible `ood_stats.json` + companion metadata with SHA-256 and non-attack disclaimer.
- [data_pipeline/pipeline.py](file:///d:/GROUP%20PROJECT/NetSentinelAI/data_pipeline/pipeline.py) — End-to-end `DataPipeline` orchestration for offline preparation & live monitoring.

---

## 5. Verification & Test Results

### Environment Observed
- Project `.venv` (`.\.venv\Scripts\python.exe`): **Python 3.12.10**, `pytest 9.2.0`, `pandas 3.1.2`, `numpy 2.5.5`, `scikit-learn 1.10.0`, `xgboost 3.5.0`, `shap 0.54.1`, `pydantic 2.14.4`.

### Pandas 3.x Compatibility Root Cause & Fix
During initial `.venv` testing under **Pandas 3.1.2** (`62 passed, 3 failed`), three tests failed with `ValueError: assignment destination is read-only`:
- `data_pipeline/dataset_splitting.py` (`time_based` and `session_aware` fallback paths)
- `data_pipeline/feature_engineering.py` (`src_unique_dst_ports_window` reconstruction)
- `tests/test_preprocessor_integration.py::test_full_offline_pipeline_preparation` (cascading from `feature_engineering.py`)

**Dual root cause identified:**
1. **Copy-on-Write read-only NumPy arrays:** `Series.to_numpy(dtype=np.float64)` can return a read-only view in Pandas 3.x, so in-place `ts_sec[na_mask] = np.nan` raised `ValueError`.
2. **Datetime unit bug:** Pandas 3.x parses ISO timestamps as non-nanosecond resolution (e.g., `datetime64[us, UTC]` or `datetime64[s, UTC]`), so `.astype("int64") / 1e9` silently scaled timestamps incorrectly by `1,000x` or `1,000,000,000x`, breaking 60-second rolling windows and `embargo_seconds`.

**Fix applied:** Added unit-agnostic `timestamps_to_epoch_seconds()` in `data_pipeline/feature_engineering.py` (reused by `dataset_splitting.py` and exported in `data_pipeline/__init__.py`) computing `(ts_parsed - pd.Timestamp("1970-01-01T00:00:00Z")).dt.total_seconds().to_numpy(dtype=np.float64, copy=True)` with `np.where(na_mask, np.nan, sec)` so all resolutions (`s`/`ms`/`us`/`ns`) return accurate, writable `float64` arrays preserving `NaT` as `NaN`. Added regression tests in `tests/test_feature_engineering.py` (`test_timestamps_to_epoch_seconds_all_pandas_units_and_nat`) and `tests/test_dataset_splitting.py` (`test_time_based_split_embargo_seconds_and_missing_timestamps`).

### Exact Executed Commands & Outcomes

1. **Complete repository pytest suite (`.venv` Python 3.12.10):**
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v --tb=short
   ```
   - Initial run (before fix): **`62 passed, 3 failed`** (`ValueError: assignment destination is read-only`).
   - Post-fix run: **`67 passed in 5.04s`** (`0 failed, 0 skipped`) — includes all existing `detection/` and `agent/` tests, `test_ood_reference_roundtrip_and_martin_compatibility` (`OODReferenceStats.from_dict()` verified live), `test_end_to_end_processed_batch_into_detection_engine` (`DetectionEngine.analyze_batch()` verified live), and `test_full_offline_pipeline_preparation` — *VERIFIED*.
2. **End-to-end preprocessing demo (`.\.venv\Scripts\python.exe scripts/demo_preprocessing_pipeline.py`):**
   - Outcome: **Exit `0`** (`protocol_compliant: true`, `schema_version_matches: true`, `schema_hash_matches: true`, `matrix_shape: [1000, 28]`, `130.446 ms`, `7,666.0 flows/sec`, peak RAM `2,769.5 KB`) — *VERIFIED*.
3. **End-to-end synthetic detection demo (`.\.venv\Scripts\python.exe scripts/demo_synthetic_pipeline.py`):**
   - Outcome: **Exit `0`** (`NORMAL: 1`, `MALICIOUS: 10`, `UNKNOWN_OOD: 1`, `UNCERTAIN_REVIEW: 1`) — *VERIFIED*.
4. **CLI verification (earlier Anaconda run on 5,000-row synthetic CIC CSV):**
   - Outcome: `inspect_dataset.py` exit `0`, `validate_dataset.py` exit `0`.

---

## 6. Actual Resource Benchmarks (Synthetic Fixtures Only)

| Workload | Rows | Elapsed Time | Throughput | Peak Traced Python RAM |
|---|---|---|---|---|
| `FlowPreprocessor.transform()` (`RawNetworkFlow` → `ProcessedFlowBatch`, `.venv` Py 3.12.10) | `1,000` | `130.446 ms` | `7,666.0 flows/sec` | `2,769.5 KB` (`2.70 MB`) |
| `DataPipeline.prepare_dataset()` (chunked CSV `chunk_size=1000` → `.npz` + bundles + OOD + ref dist, Anaconda Py 3.13.5) | `5,000` | `5.062 s` | `987.8 rows/sec` | `9.09 MB` |

*(No real-dataset benchmark yet; measured using `time.perf_counter()` and `tracemalloc` on synthetic fixtures only.)*

---

## 7. Known Limitations & Recommendations for Martin

1. **Lazy imports in `detection/__init__.py` (Recommended for Martin):** Currently, `from detection.schema import ...` triggers `import shap` and `import xgboost`. Converting `detection/__init__.py` to lazy imports (`__getattr__`) would let lightweight ETL/collector environments import `detection.schema` and `detection.contracts` cleanly without `_schema_bridge.py`.
2. **Empty `ProcessedFlowBatch` contract:** `FlowPreprocessor.transform([])` safely returns an empty `ProcessedFlowBatch(records=[], features=[])`, whereas `DetectionEngine.analyze_batch()` raises `SchemaValidationError` on 0-row batches. Martin's caller loop should check `if batch.records:` before calling `analyze_batch()`.
3. **Byte-layer skew (CSV vs live):** CIC CSVs use L4 payload bytes; live capture uses L3 IP-layer bytes. Prefer PCAP replay (`extract_raw_flows_from_pcap`) for final production training.
4. **Real-dataset verification pending:** All unit, integration, and demo checks passed on `.venv` (Python 3.12.10, `67 passed`). Real CIC-IDS2017/2018 CSV and PCAP-replay runs remain **`NOT VERIFIED`** until local datasets are supplied.
5. **Repo doc ownership labels:** Update *Divy* ↔ *Krish* in `PROJECT_ARCHITECTURE.md`, `FEATURE_SCHEMA.md`, `INTEGRATION_CONTRACT.md`, and `README.md` if desired during PR review.
6. **CSVIngestionEngine performance note:** Uses `engine="python"` so `on_bad_lines` captures every malformed row explicitly without silent drops; for multi-million-row clean CSVs, throughput can be sped up in a future iteration via a C-engine fast path with fallback on `ParserError`.
7. **Shared-file updates:**
   - `pyproject.toml`: Updated `[tool.setuptools.packages.find]` to `include = ["detection*", "agent*", "data_pipeline*"]`. No new package dependencies were added.
   - `INTEGRATION_CONTRACT.md`: Documented empty-batch handling (`if batch.records:` guard before `DetectionEngine.analyze_batch()`).
   - `.gitignore` *(still flagged for Martin)*: Already excludes `.venv/`, `venv/`, `__pycache__/`, `.pytest_cache/`, `data/raw/`, `data/processed/`, `models/*.joblib`, `models/*.json`, `*.db*`, `logs/`. Consider adding `datasets/`, `prepared/`, `*.pcap`, `*.pcapng`, `.env`, `.env.*`, `*.pem`, and `*.key` to prevent accidental commit of raw captures, prepared `.npz` outputs, or secrets.

---

## 8. Integration Instructions for Martin

```python
from data_pipeline import FlowPreprocessor, PreprocessingConfig
from detection import DetectionEngine, ModelManager

# 1. Live path (PreprocessorProtocol -> ProcessedFlowBatch -> DetectionEngine)
preprocessor = FlowPreprocessor(
    config=PreprocessingConfig(
        missing_policy="reject",
        inf_policy="reject",
        bound_violation_policy="reject",
        scaling_strategy="none",  # keep physical units for DetectionEngine & OODReferenceStats
    )
)
raw_flows = collector.collect_batch(max_flows=100, timeout_sec=5.0)
batch = preprocessor.transform(raw_flows)
if batch.records:  # guard against empty batches
    report = detection_engine.analyze_batch(batch)

# 2. Optional offline monitoring check
from data_pipeline import DataPipeline
mon_report = DataPipeline().monitor_incoming(
    incoming=df_live,
    reference_path="prepared/cic2017_v1/reference_distribution.json",
)
```

---

## 9. Ayush's Training Handover

See [AYUSH_TRAINING_HANDOVER.md](AYUSH_TRAINING_HANDOVER.md) for full CLI commands, `.npz` schema, class taxonomy, splitting guidance, and limitations.

---

## 10. Files Created & Git State

- **Git branch:** `feature/krish-data-pipeline` (HEAD `68c7454`, **no commits/pushes/merges/PRs performed** per instructions).
- **Modified existing files:** **None** (zero changes to `detection/`, `agent/`, existing tests, or shared contract docs).
- **Created files (29 total, all within Krish's scope):**
  - `data_pipeline/` (13): `__init__.py`, `_schema_bridge.py`, `config.py`, `dataset_registry.py`, `label_mapping.py`, `data_validation.py`, `ingestion.py`, `feature_engineering.py`, `preprocessing.py`, `dataset_splitting.py`, `distribution_monitor.py`, `ood_reference.py`, `pipeline.py`
  - `scripts/` (4): `inspect_dataset.py`, `prepare_dataset.py`, `validate_dataset.py`, `demo_preprocessing_pipeline.py`
  - `tests/` (8): `test_ingestion.py`, `test_label_mapping.py`, `test_feature_engineering.py`, `test_preprocessing.py`, `test_dataset_splitting.py`, `test_distribution_monitor.py`, `test_ood_reference.py`, `test_preprocessor_integration.py`
  - Documentation (4): `DATASET_SELECTION_REPORT.md`, `FEATURE_COMPATIBILITY_MATRIX.md`, `AYUSH_TRAINING_HANDOVER.md`, `KRISH_DATA_PIPELINE_REPORT.md`
