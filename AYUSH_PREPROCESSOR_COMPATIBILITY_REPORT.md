# NETSENTINEL AI 2.0 — Preprocessor Compatibility Report

**Author:** Ayush (Member 4: ML Training, Evaluation, Calibration & Integration Support)  
**Date:** 2026-12-23  
**Git Branch:** `feature/ayush-model-training`  
**Loader Audited:** `data_pipeline.preprocessing.FlowPreprocessor.load(..., verify_checksum=True)`

---

## 1. Comparison of Preprocessor Artifacts

Both `prepared/cic2017_v1/preprocessor_bundle.json` and `models/v2/candidate_003/preprocessing_metadata.json` were tested directly with `FlowPreprocessor.load(..., verify_checksum=True)` and compared byte-for-byte.

| Check | `prepared/cic2017_v1/preprocessor_bundle.json` | `models/v2/candidate_003/preprocessing_metadata.json` | Status |
|---|---|---|---|
| **Valid `FlowPreprocessor.load()` input** | Yes | Yes | **VERIFIED** |
| **File SHA-256** | `548a72b6173266df72d8fbb4b7e9cd3c378b9fea9bce6cbbb1f2ca1a89808b7c` | `548a72b6173266df72d8fbb4b7e9cd3c378b9fea9bce6cbbb1f2ca1a89808b7c` | **VERIFIED (Byte-Identical)** |
| **Envelope Checksum (`verify_checksum=True`)** | Passed | Passed | **VERIFIED** |
| **Schema Version & Hash** | `2.0.0` / `6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a` | Identical | **VERIFIED** |
| **28-Feature Order** | Exact match (`CANONICAL_FEATURE_NAMES`) | Exact match (`CANONICAL_FEATURE_NAMES`) | **VERIFIED** |
| **Fitted State (`is_fitted` / `fit_row_count`)** | `True` / `1,523,784` (`2026-12-23T09:17:44.698401+00:00`) | `True` / `1,523,784` (`2026-12-23T09:17:44.698401+00:00`) | **VERIFIED** |
| **Physical Units & `scaling_strategy`** | `"none"` (unscaled physical canonical units) | `"none"` (unscaled physical canonical units) | **VERIFIED** |

---

## 2. Authoritative Runtime Artifact & Krish Pipeline Compatibility

- **Authoritative Runtime Artifact:** **`models/v2/candidate_003/preprocessing_metadata.json`** (for self-contained bundle deployment, since `artifact_exporter.py` copied `prepared/cic2017_v1/preprocessor_bundle.json` verbatim into the bundle directory). Both files are byte-identical and interchangeable.
- **Krish `data_pipeline/` Compatibility (`VERIFIED`):**
  - `FlowPreprocessor.transform(flows: Sequence[RawNetworkFlow]) -> ProcessedFlowBatch` produces exact `28`-column `float64` finite matrices in `CANONICAL_FEATURE_NAMES` order, with `schema_version = "2.0.0"` and `CANONICAL_SCHEMA_HASH`.
  - Physical bounds (`validate_row_bounds`), `NaN`/`±inf` rejection (`missing_policy="reject"`, `inf_policy="reject"`, `bound_violation_policy="reject"`), and empty-batch handling (`ProcessedFlowBatch(records=[], features=[])`) match `DetectionEngine` contracts without modification.
  - Note: `DetectionEngine.analyze_batch()` raises `SchemaValidationError` on 0-row batches; callers must guard with `if batch.records:` as documented in `INTEGRATION_CONTRACT.md`.
