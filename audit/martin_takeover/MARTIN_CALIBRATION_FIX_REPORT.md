# MARTIN CALIBRATION FIX REPORT

**Target Module:** [training/calibration.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/training/calibration.py)  
**Test Suite:** [tests/test_calibration.py](file:///c:/Users/rakes/OneDrive/Desktop/Projects%20&%20Researchs/Projects/NetSentinelAI/tests/test_calibration.py)

---

## 1. Defect Identified in Prior Implementation

Previously, `compute_safe_cv_folds(y_encoded, requested_cv=3)` in `training/calibration.py` computed:

```python
return max(2, min(requested_cv, min_support))
```

When a binary or multiclass training split contained only `1` sample in its rarest class (`min_support == 1`) or only `1` class (`unique_classes.size < 2`), `max(2, ...)` forced `cv = 2`. Passing `cv=2` to scikit-learn's `CalibratedClassifierCV` fails on stratified splitting (or breaks downstream assumptions). Furthermore, `CalibrationResult` lacked explicit `is_calibrated` / `fallback_used` / `fallback_reason` provenance fields to distinguish a skipped/fallback estimator from a genuinely calibrated model.

---

## 2. Implemented Fixes

1. **Strict Input Validation (`_validate_calibration_inputs`):**
   - Enforces 2D feature matrices, 1D target labels, non-empty arrays, matching row counts, finite numeric values, and non-negative finite 1D `sample_weight` arrays when supplied.
2. **Safe CV Fold Computation (`compute_safe_cv_folds`):**
   - Rejects empty / non-1D `y_encoded` and `requested_cv < 2` with `ValueError`.
   - Returns `0` when `< 2` distinct classes exist.
   - Returns `1` (exact `min_support`) when rarest class support is `1`, NEVER inflating to `2`.
   - Returns `min(requested_cv, min_support)` when `min_support >= 2`.
3. **Explicit Uncalibrated Fallback (`fit_calibrated_classifier` & `evaluate_calibration_methods`):**
   - When `safe_cv < 2` for `'sigmoid'` or `'isotonic'`, fits `base_estimator` directly (preserving `sample_weight`) without `CalibratedClassifierCV`, attaching `estimator.netsentinel_calibration_info_` with `applied_method="none"`, `is_calibrated=False`, `calibration_applied=False`, `fallback_used=True`, `fallback_reason=...`, `min_class_support`, and `cv_folds_used=0`.
   - In `evaluate_calibration_methods`, when `not can_calibrate` and multiple methods (e.g. `("sigmoid", "none")` or `("none", "sigmoid")`) are passed, calibration methods are evaluated first so `"none"` cannot erase fallback provenance, and `CalibrationResult.selected_method` is accurately set to `"none"` with `is_calibrated=False`.
   - Added `_extract_binary_positive_probs` so single-class estimators (1-column `predict_proba`) score cleanly in `_score_binary_calibration` rather than throwing `IndexError`.
   - Unrelated estimator exceptions inside `fit()` propagate unhindered.
4. **SHAP & ModelManager Compatibility Preserved:**
   - Uncalibrated base estimators returned on fallback are directly compatible with `detection.model_manager.extract_tree_estimators()` (`isinstance(model, CalibratedClassifierCV)` else `[model]`) and `ShapExplainer`.

---

## 3. Verification Summary

All 7 tests in `tests/test_calibration.py` passed (`pytest tests/test_calibration.py -v --tb=short` and full suite `98 passed`):
- Balanced binary calibration & `extract_tree_estimators` parity.
- Imbalanced binary calibration (`min_support=2` clamps to `cv=2`).
- Single-sample minority class (`compute_safe_cv_folds == 1`, uncalibrated fallback metadata & `extract_tree_estimators`).
- Single-class training set (`compute_safe_cv_folds == 0`, fallback metadata preserved even with `"none"` also listed).
- Empty / mismatched inputs rejected; unrelated estimator `RuntimeError` propagates unhidden.
- Both `sigmoid` and `isotonic` calibration exercised when training split size >= 500 (`N_train = 540`).
