# NETSENTINEL AI 2.0 — Independent Model Bundle Verification Report

**Author:** Ayush (Member 4: ML Training, Evaluation, Calibration & Integration Support)  
**Date:** 2026-12-23  
**Git Branch:** `feature/ayush-model-training`  
**Schema Version:** `2.0.0` (`CANONICAL_SCHEMA_HASH = 6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`)

---

## 1. Summary of Independent Verification (`ModelManager.load_bundle(..., verify_checksums=True)`)

All three bundles under `models/v2/` were independently loaded and verified using the unmodified `detection.model_manager.ModelManager.load_bundle()` implementation with `verify_checksums=True`.

| Bundle | `bundle_version` | Load Time (ms) | `attack_threshold` | `multiclass_attack_threshold` | `review_threshold` | Status |
|---|---|---:|---:|---:|---:|---|
| `models/v2/candidate_001` | `2.0.0-cic2017-baseline-001` | 175.5 | 0.15 | 0.14 | 0.14 | **VERIFIED** |
| `models/v2/candidate_002` | `2.0.0-cic2017-opt-002` | 349.2 | 0.66 | 0.82 | 0.41 | **VERIFIED** |
| **`models/v2/candidate_003`** *(Recommended)* | **`2.0.0-cic2017-opt-003`** | **310.6** | **0.41** | **0.50** | **0.16** | **VERIFIED** |

---

## 2. Detailed Verification Results for `models/v2/candidate_003`

| # | Verification Check | Result | Observed Evidence |
|---:|---|---|---|
| 1 | **Manifest SHA-256 Checksums** (`verify_checksums=True`) | **VERIFIED** | All 6 artifacts (`rf_binary.joblib`, `xgb_binary.joblib`, `rf_multiclass.joblib`, `xgb_multiclass.joblib`, `isolation_forest.joblib`, `ood_stats.json`) passed SHA-256 verification. |
| 2 | **Schema Version & Canonical Hash** | **VERIFIED** | `schema_version == "2.0.0"`, `schema_hash == "6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a"`. |
| 3 | **Exact 28-Feature Order** | **VERIFIED** | `tuple(manifest["feature_names"]) == detection.schema.CANONICAL_FEATURE_NAMES`. |
| 4 | **All Five Model Artifacts** | **VERIFIED** | `rf_binary`, `xgb_binary`, `rf_multiclass`, `xgb_multiclass`, `isolation_forest` deserialized cleanly via `joblib.load()` without errors. |
| 5 | **OOD Statistics (`OODReferenceStats`)** | **VERIFIED** | Loaded `OODReferenceStats` with all 6 class profiles (`NORMAL`, `DOS_DDOS`, `PORT_SCAN`, `BRUTE_FORCE`, `BOTNET`, `WEB_ATTACK`). |
| 6 | **Class Mapping** | **VERIFIED** | `classes`, `rf_multiclass_classes`, and `xgb_multiclass_classes` all equal `('NORMAL', 'DOS_DDOS', 'PORT_SCAN', 'BRUTE_FORCE', 'BOTNET', 'WEB_ATTACK')`. |
| 7 | **`DecisionPolicy` Parameters** | **VERIFIED** | `rf_binary_weight=0.4991`, `xgb_binary_weight=0.5009`, `rf_multiclass_weight=0.5046`, `xgb_multiclass_weight=0.4954`, `attack_threshold=0.41`, `multiclass_attack_threshold=0.50`, `review_threshold=0.16`, `anomaly_score_threshold=0.8456`, `ood_distance_threshold=34.651`, `extreme_ood_override_threshold=60.6393`. |
| 8 | **`DetectionEngine` Inference** | **VERIFIED** | Verified end-to-end with `DetectionEngine` + `LocalBaselineTracker` + `ShapExplainer` on `ProcessedFlowBatch` (3 flows) and CIC-IDS2017 test sample (10 flows). |

### Exact Verified SHA-256 Checksums (`models/v2/candidate_003/manifest.json`)
- `rf_binary.joblib`: `5dff7ac2149ccf818406b9e27b82b0c182d1639b5d6b8a92baa40a76a6ebc9e7`
- `xgb_binary.joblib`: `fd340734e8b102cf8c5304fe84853f70c5c2c40446db7fa6eb348f052fdc6317`
- `rf_multiclass.joblib`: `71f9377dc3957dacd6c5396d1629579978fb7f19cea238f8aa70a8d211567372`
- `xgb_multiclass.joblib`: `70928f1fa988020e0b20fb4348543d5ae066d65bc8c094dbd7208a9c00b39a34`
- `isolation_forest.joblib`: `617d85a32819e3a1a321a6da62c2ff73f87d319c80273aa50ee200d9e00e54f5`
- `ood_stats.json`: `c2553a05ede511ef4f4bed69f7ab923e9083f81fc700727614333cca37f55103`

---

## 3. Reproducible Verification Command

```bash
.venv/bin/python -c "
from detection.model_manager import ModelManager
for c in ('candidate_001', 'candidate_002', 'candidate_003'):
    m = ModelManager.load_bundle(f'models/v2/{c}', verify_checksums=True)
    print(c, 'VERIFIED:', m.bundle_version, 'thr=', m.decision_policy.attack_threshold)
"
```
