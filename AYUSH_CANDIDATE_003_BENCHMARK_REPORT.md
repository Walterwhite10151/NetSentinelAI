# NETSENTINEL AI 2.0 — `candidate_003` Independent Performance Benchmark Report

**Author:** Ayush (Member 4: ML Training, Evaluation, Calibration & Integration Support)  
**Date:** 2026-12-23  
**Git Branch:** `feature/ayush-model-training`  
**Bundle Benchmarked:** `models/v2/candidate_003` (`bundle_version = "2.0.0-cic2017-opt-003"`)  
**Status:** **`VERIFIED` (Offline Matrix Benchmark) / `NOT VERIFIED` (Live Wire Capture)**

---

## 1. Hardware & Software Configuration

- **Hardware:** Apple Silicon (`macOS-27.3-arm64-arm-64bit`), 10 CPU cores, 16 GiB RAM
- **Python:** `3.12.16` (`.venv`)
- **Core Libraries:** `numpy 2.5.5`, `pandas 3.1.2`, `scikit-learn 1.10.0`, `xgboost 3.5.0`, `shap 0.54.1`, `pydantic 2.14.4`, `joblib 1.6.0`
- **Dataset Matrix:** `prepared/cic2017_v1/test.npz` (28 canonical `float64` features)
- **Bundle Size on Disk (`models/v2/candidate_003`):** `43.71 MB` total (`rf_binary.joblib` 18 MB, `rf_multiclass.joblib` 20 MB, `xgb_multiclass.joblib` 2.8 MB, `isolation_forest.joblib` 1.6 MB, `xgb_binary.joblib` 875 KB, `ood_stats.json` 14 KB, `manifest.json` 3.7 KB)

---

## 2. Bundle Load & Per-Stage Latency / Throughput (`candidate_003`)

- **Bundle Load Time (`ModelManager.load_bundle(..., verify_checksums=True)`):**
  - Median across 3 runs: **`294.43 ms`** (runs: `294.43 ms`, `320.65 ms`, `286.99 ms`)

### Stage-Separated Measurements (5 repeats, median reported)

*(Note: `Model Inference` and `DecisionEngine` were measured inside `tracemalloc` to capture peak Python RAM, which adds Python allocation-tracing overhead; `DetectionEngine (no SHAP)` and `DetectionEngine (SHAP flagged_only)` were measured without `tracemalloc`.)*

| Batch Size | Model Inference (`predict_raw`, ms) | `DecisionEngine` (ms) | `Model + DE` Throughput (flows/sec) | `DetectionEngine` No-SHAP (ms / flows/sec) | `DetectionEngine` SHAP `flagged_only` (ms) | SHAP Overhead (`SHAP - NoSHAP`, ms) | Peak Traced Python RAM (KB) |
|---:|---:|---:|---:|---|---:|---:|---:|
| **1** | 166.45 | 0.30 | 6.0 | 86.2 ms (`11.6` flows/sec) | 85.15 | ~0.0 *(0 flagged or cached)* | 165.0 |
| **32** | 181.06 | 8.86 | 168.5 | 87.6 ms (`365.4` flows/sec) | 88.36 | +0.79 | 193.5 |
| **128** | 181.26 | 38.75 | 581.8 | 94.7 ms (`1,351.9` flows/sec) | 97.08 | +2.40 | 257.9 |
| **512** | 186.09 | 152.75 | 1,511.0 | 120.3 ms (`4,257.1` flows/sec) | 127.63 | +7.36 | 578.4 |
| **1024** | 195.90 | 320.19 | 1,984.2 | 154.6 ms (`6,623.2` flows/sec) | *(not run at 1024)* | — | 1,077.4 |

---

## 3. Observations & Operational Notes

1. **Why `candidate_003` is ~2× larger/slower per single-flow call than `candidate_001`:** `candidate_003` uses deeper Random Forests (`n_estimators=140`, `max_depth=24`, `isotonic` CV=3) vs `candidate_001` (`n_estimators=100`, `max_depth=16`), increasing `rf_binary`+`rf_multiclass` size from `17.8 MB` to `38 MB` and single-batch model latency from `~104 ms` to `~166 ms` (`86.2 ms` without `tracemalloc`).
2. **Batching Efficiency:** Fixed scikit-learn/XGBoost dispatch overhead (~`85 ms`) dominates small batches (`bs=1..32`). Batching `128–512` flows achieves **`1,351.9–4,257.1 flows/sec`** (`DetectionEngine` without SHAP) with **`< 0.6 MB`** peak traced Python RAM.
3. **SHAP Overhead (`explain_mode="flagged_only"`):** Steady-state vectorized `ShapExplainer` adds only **`+2.40 ms` at `bs=128`** and **`+7.36 ms` at `bs=512`** once explainers are cached.
4. **Scope Disclaimer:** Measures offline canonical-matrix inference and CPU decision routing ONLY; excludes OS packet capture (`ScapyCaptureBackend`), flow aggregation, and Streamlit rendering.
