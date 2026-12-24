# MARTIN TEST & VERIFICATION RESULTS

**Branch:** `feature/martin-ml-integration-fixes`  
**Base Commit:** `9709bd9637f8a9bb31579fe507e197fd9137a293`  
**Environment:** Windows (win32), Python `3.14.5 (tags/v3.14.5:5607950, May 10 2026, 10:43:50) [MSC v.1944 64 bit (AMD64)]`, `pytest 9.2.0`, `numpy 2.5.5`, `pandas 3.1.2`, `scikit-learn 1.10.0`, `xgboost 3.4.1`, `shap 0.54.1`, `pydantic 2.14.4`, `joblib 1.6.0`, `setuptools 84.2.1`.

> [!NOTE]
> All test runs below execute on **synthetic test fixtures and deterministic unit tests**. No real CIC-IDS2017 / CSE-CIC-IDS2018 CSVs, trained binary bundles (`models/v2/candidate_001..003`), or live PCAP captures were present in this environment.

---

## 1. Full Repository Pytest Suite

```powershell
.\.venv\Scripts\python.exe -m pytest -v --tb=short
```

- **Collected:** `98` items
- **Passed:** `98`
- **Failed:** `0`
- **Skipped:** `0`
- **Errors:** `0`
- **Execution Time:** `108.44s (0:01:48)`

All test modules covered and passing inside the 98-item suite:
- Calibration & rare-class fallback (`tests/test_calibration.py`): 7 passed
- Training pipeline, leakage detection, encoding regression (`tests/test_training_pipeline.py`): 4 passed
- Reproducible dataset preparation & CLI (`tests/test_dataset_preparation.py`): 2 passed
- Candidate config reconstruction & CLI loader (`tests/test_candidate_configs.py`): 1 passed
- Device-specific baseline scenarios (`tests/test_device_baseline.py`): 5 test functions covering all 12 required scenarios
- Existing SQLite local baseline (`tests/test_local_baseline.py`): 3 passed
- Artifact export, ModelManager & evaluation (`tests/test_artifact_export.py`, `tests/test_model_evaluation.py`, `tests/test_model_manager.py`, `tests/test_model_manager_integration.py`, `tests/test_threshold_optimizer.py`)
- Detection, DecisionEngine & Explainability (`tests/test_decision_engine.py`, `tests/test_detection_engine_integration.py`, `tests/test_schema_and_contracts.py`, `tests/test_explainability.py`)
- Synthetic packet-to-detection E2E & collector (`tests/test_end_to_end_pipeline.py`, `tests/test_network_collector.py`)
- Data pipeline (`tests/test_ingestion.py`, `tests/test_label_mapping.py`, `tests/test_feature_engineering.py`, `tests/test_preprocessing.py`, `tests/test_preprocessor_integration.py`, `tests/test_dataset_splitting.py`, `tests/test_distribution_monitor.py`, `tests/test_ood_reference.py`)

---

## 2. Targeted Verification Checks Executed After Final Code Edits

| Check | Outcome | Observed Result |
|---|---|---|
| Calibration targeted run (`tests/test_calibration.py` + `tests/test_training_pipeline.py`) | **PASSED** (`11 passed in 79.32s`) | Rare-class (`min_support=1`), single-class, empty input, balanced/imbalanced, sigmoid+isotonic (`N_train=540`), fallback metadata verified. |
| Dataset prep & candidate configs (`tests/test_dataset_preparation.py` + `tests/test_candidate_configs.py`) | **PASSED** (`3 passed in 1.05s`) | Synthetic CICFlowMeter prep, `UNKNOWN` -> `unknown_ood.npz`, deduplication, embargo, zero leakage, and all 3 candidate JSONs verified. |
| `scripts/prepare_training_dataset.py --help` | **PASSED** (`exit=0`) | Usage printed cleanly. |
| Schema & contract check (`detection.schema`) | **PASSED** (`exit=0`) | `2.0.0`, `6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`, `28` features, `6` canonical classes unchanged. |

---

## 3. Package Installation, External Imports, CLI Smoke & `pip check`

- Added `training*` to `[tool.setuptools.packages.find]` in [pyproject.toml](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/pyproject.toml).
- Installed missing `setuptools-84.2.1` in `.venv`, then installed editable package via `pip install --no-build-isolation --no-deps -e .` (`netsentinel-ai-2.0.0`).
- **External directory import test (from `$env:TEMP`):**
  - `import detection, agent, data_pipeline, training` -> **PASSED** (`EXTERNAL_IMPORTS_OK`).
- **CLI `--help` smoke tests:**
  - `scripts/run_training.py --help` -> **PASSED**
  - `scripts/evaluate_models.py --help` -> **PASSED**
  - `scripts/benchmark_inference.py --help` -> **PASSED**
  - `scripts/inspect_training_dataset.py --help` -> **PASSED**
  - `scripts/prepare_training_dataset.py --help` -> **PASSED**
- **`python -m pip check`:**
  - Returned **exit code 1**: `netsentinel-ai 2.0.0 requires scapy, which is not installed.` (No live packet capture or PCAP tests relying on `scapy` ran against a live NIC; `scapy` synthetic packet tests mock/exercise scapy fallback paths safely).

---

## 4. Absent Assets (Not Verified Locally)

- Raw CIC-IDS2017 / CSE-CIC-IDS2018 / UNSW-NB15 CSV datasets: **NOT PRESENT**
- `prepared/cic2017_v1/` & `prepared/cse_cic_ids2018_v1/`: **NOT PRESENT**
- `models/v2/candidate_001/`, `candidate_002/`, `candidate_003/`: **NOT PRESENT**
- Real-network PCAP parity & multi-day `BOTNET` retraining: **NOT VERIFIED**
