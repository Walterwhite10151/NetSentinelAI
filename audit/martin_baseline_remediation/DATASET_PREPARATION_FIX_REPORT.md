# Dataset Preparation Correctness Fix Report (`AUD-11`, `AUD-12`)

**Modified Module:** `training/dataset_preparer.py`  
**Regression Tests:** `tests/test_audit_remediation_regression.py::test_aud11_aud12_embargo_enforcement_and_train_only_standard_scaling`, `tests/test_dataset_preparation.py`

---

## 1. Boundary Embargo Allocation Fix (`AUD-11`)

- Replaced the silent `len(va_candidate) > cfg.embargo_rows` bypass with deterministic pre-split embargo reservation:
  - Reserves explicit `emb1` (`train | val`) and `emb2` (`val | test`) gaps of size `cfg.embargo_rows` whenever stratum size `m >= 3 + 2 * cfg.embargo_rows`, distributing `m - 2 * cfg.embargo_rows` proportionally across `(train, val, test)`.
  - When a stratum is smaller (`3 <= m < 3 + 2 * cfg.embargo_rows`), records the stratum in `affected_strata`, logs a clear warning, applies the maximum partial non-empty embargo (or fails loudly when `strict_embargo=True`).
  - Persists `requested_embargo_rows_per_boundary`, `applied_embargo_rows`, and `affected_strata` inside `dataset_manifest.json` and `preparation_report.json`.
  - Validates `len(X_train) > 0 and len(X_val) > 0 and len(X_test) > 0` before downstream artifacts fit.

## 2. Train-Only Fitted Preprocessing Separation (`AUD-12`)

- Separated pre-split stateless row validation (`stateless_cleaner` hardcoded with `scaling_strategy="none"`, rejecting only NaN, Inf, and physical bound violations) from learned preprocessing (`train_preprocessor` using `cfg.scaling_strategy`, fitted strictly on `X_dedup[tr_idx]`, then applied to `val`, `test`, and `unknown_ood`).
- Because raw physical canonical bounds are evaluated before scaling in `FlowPreprocessor.transform_matrix()`, `scaling_strategy="standard"` now transforms `train`, `val`, `test`, and `unknown_ood` cleanly without val/test leakage or spurious empty-train rejections.

---

## 3. Verification & Boundaries

- **Implemented & Tested Synthetically:** Yes (`m=30, embargo_rows=5` drops exact `10` boundary rows; `strict_embargo=True` raises cleanly on `m=8`; `scaling_strategy="standard"` with `100x` val/test magnitudes matches `train`-only means cleanly).
- **Verified Against Real Datasets:** **Still pending** (real CIC-IDS2017 / CSE-CIC-IDS2018 / UNSW-NB15 CSV files absent locally).
- **Verified With Actual Live Captures:** N/A (offline batch preparation).
