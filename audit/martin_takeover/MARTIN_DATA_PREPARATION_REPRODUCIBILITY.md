# MARTIN DATA PREPARATION REPRODUCIBILITY REPORT

**Modules Added:** [training/dataset_preparer.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/training/dataset_preparer.py), [scripts/prepare_training_dataset.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/scripts/prepare_training_dataset.py)  
**Test Suite:** [tests/test_dataset_preparation.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/tests/test_dataset_preparation.py)  
**Candidate Configs (Task D):** [configs/candidates/](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/configs/candidates/README.md)

---

## 1. Gap Resolved

While `data_pipeline/pipeline.py` (`DataPipeline.prepare_dataset`) already provided generic ingestion and `stratified`/`time_based`/`group_based`/`session_aware` splitting, it did NOT implement the exact CIC-IDS2017 preparation protocol described in Ayush's validation report:
1. It kept `UNKNOWN` labels (`Infiltration`, `Heartbleed`, etc.) inside supervised splitting rather than isolating them to `unknown_ood.npz`.
2. It did not detect/resolve contradictory duplicate 28-feature vectors or record stage-by-stage deduplication counts in `preparation_report.json`.
3. It did not implement `within_file_class_chronological_with_embargo` splitting with deterministic timestamp sorting, embargo pruning, and exact post-split feature-vector overlap rejection.

---

## 2. Implemented Workflow (`ReproducibleDatasetPreparer`)

1. **Deterministic Ingestion:** Discovers CSVs in sorted order (`_resolve_input_files`), detects encoding via incremental UTF-8/CP1252 inspection (`_detect_encoding`), and reads chunked CSVs (`chunk_size=50_000`) while retaining `source_file` and `original_label`.
2. **Label Normalization & Unknown Isolation:** Uses `LabelNormalizer(unknown_label_policy="mark_unknown")`. Drops malformed/invalid labels, separates `UNKNOWN` rows into `unknown_ood.npz` (NEVER mapped to `NORMAL` and never allowed into `train`/`val`/`test`).
3. **Canonical 28-Feature Reconstruction:** Uses `FeatureEngineer.transform_dataset_frame()` enforcing `SCHEMA_VERSION="2.0.0"` and `CANONICAL_SCHEMA_HASH=6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`. Records `byte_semantics` and per-feature status (`directly_available`, `reconstructed`, `unsupported`).
4. **Stateless Validation & Deterministic Deduplication:** Rejects NaN/Inf/physical-bound violations before grouping exact float64 canonical 28-feature vectors:
   - Conflicting normalized labels -> resolved via `contradiction_policy="drop_all"` (default, removes all ambiguous rows) or `"majority_vote_or_drop"`.
   - Consistent duplicate vectors -> deduplicated deterministically (keeping earliest capture order).
5. **Within-File, Within-Class Chronological Split + Embargo:** Splits chronologically within each `(source_file, normalized_label)` stratum using `embargo_rows` and `embargo_seconds`, reports missing classes honestly without fabricating data, and gates on `audit_cross_split_leakage()` (requires zero cross-split duplicate feature vectors).
6. **Train-Only Fitting & Export:** Fits `FlowPreprocessor`, `DataQualityMonitor`, and `OODReferenceStats` strictly on `train`, and exports `train.npz`, `val.npz`, `test.npz`, `unknown_ood.npz` (when present), `preprocessor_bundle.json`, `reference_distribution.json`, `ood_reference_stats.json`, `preparation_config.json`, `dataset_manifest.json`, and `preparation_report.json`.

---

## 3. Reconstructed Candidate Configs (`configs/candidates/`)

Created loadable `TrainingPipelineConfig` JSON files (`candidate_001.json`, `candidate_002.json`, `candidate_003.json`) matching `AYUSH_OPTIMIZATION_REPORT.md` & `AYUSH_MODEL_EVALUATION_REPORT.md`, each carrying `_reconstruction_metadata` explicitly documenting fields reconstructed from `training/config.py` defaults.

---

## 4. Real-Dataset Status

- **Real CIC-IDS2017 / CSE-CIC-IDS2018 / UNSW-NB15 CSV files:** **NOT PRESENT locally** (git-ignored and absent from workspace).
- **Verified Scope:** Workflow correctness, `UNKNOWN` isolation, contradiction removal, chronological embargo splitting, zero leakage, manifest completeness, and CLI execution are **verified on synthetic CICFlowMeter CSV fixtures only** (`is_synthetic_fixture=True`). Full reproduction on the real multi-day CIC-IDS2017 corpus remains pending dataset availability.
