# NETSENTINEL AI 2.0 — Post-ML Integration Support & Handover Report (Member 4: Ayush)

**Author:** Ayush (Member 4: ML Model Training, Evaluation, Calibration & Integration Support)  
**Project Lead:** Martin Patel (`Walterwhite10151`)  
**Git Branch:** `feature/ayush-model-training`  
**Recommended Bundle:** `models/v2/candidate_003` (`bundle_version = "2.0.0-cic2017-opt-003"`)  
**Schema Version:** `2.0.0` (`CANONICAL_SCHEMA_HASH = 6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`)

## Final Integration Verdict: **`READY WITH CONDITIONS`**

All offline ML artifacts, checksums, contracts, `FlowPreprocessor` parity, `DetectionEngine` integration, and all **85** repository tests are **`VERIFIED`**. Integration is conditioned on (1) out-of-band distribution of git-ignored model/preprocessor artifacts, (2) installing `scapy>=2.5.0` and `streamlit>=1.36.0` in target runtime environments, (3) dashboard separation of `ANALYST_REVIEW` queues from `HIGH_PRIORITY_ALERT`, and (4) future PCAP-replay/live validation (`l3_ip_total` vs `l4_payload_only`).

---

## 1. Consolidated Verification Summary

| Workstream / Task | Status | Evidence & Reference |
|---|---|---|
| **Task 1: Independent Bundle Verification** (`candidate_001/002/003`) | **VERIFIED** | [AYUSH_INDEPENDENT_BUNDLE_VERIFICATION.md](AYUSH_INDEPENDENT_BUNDLE_VERIFICATION.md) — `ModelManager.load_bundle(..., verify_checksums=True)` passed for all 3 bundles. |
| **Task 2: Preprocessor Compatibility** | **VERIFIED** | [AYUSH_PREPROCESSOR_COMPATIBILITY_REPORT.md](AYUSH_PREPROCESSOR_COMPATIBILITY_REPORT.md) — `preprocessor_bundle.json` and `candidate_003/preprocessing_metadata.json` are byte-identical (`SHA-256: 548a72b6...`), `scaling_strategy="none"`, `fit_row_count=1,523,784`. |
| **Task 3 & 4: Krish & Vivek Pipeline Compatibility** | **PARTIALLY VERIFIED** | [AYUSH_LIVE_PIPELINE_COMPATIBILITY_REPORT.md](AYUSH_LIVE_PIPELINE_COMPATIBILITY_REPORT.md) — Schema/Feature 28 preserved; **8/28** byte/length features differ (`l4_payload_only` CSV vs `l3_ip_total` live); PCAP replay & live capture `NOT VERIFIED`. |
| **Task 5: End-to-End `DetectionEngine` Integration** | **VERIFIED** | `ParsedPacket → FlowAggregator → RawNetworkFlow → FlowPreprocessor → ProcessedFlowBatch → DetectionEngine.analyze_batch()` passed with `candidate_003` + `LocalBaselineTracker` + `ShapExplainer` (synthetic fixtures). |
| **Task 6: Divy Dashboard Interface Handover** | **VERIFIED** | Exact contracts documented in Section 2 below from `detection/contracts.py` & `detection/schema.py`. |
| **Task 7: `candidate_003` Performance Benchmark** | **VERIFIED** | [AYUSH_CANDIDATE_003_BENCHMARK_REPORT.md](AYUSH_CANDIDATE_003_BENCHMARK_REPORT.md) — `294.43 ms` load, `1,351.9–6,623.2 flows/sec` (`DetectionEngine` no-SHAP, `bs=128..1024`), `+2.40 ms` SHAP overhead at `bs=128`. |
| **Task 8: Complete Repository Test Suite** | **VERIFIED** | `.venv/bin/python -m pytest -v --tb=short` → **`85 passed`** (0 failed, 0 skipped). |

---

## 2. Dashboard Integration Handover for Divy (`detection/contracts.py` & `detection/schema.py`)

Divy's Streamlit dashboard (`DashboardConsumerProtocol.publish_report(report: BatchDetectionReport)`) receives exact Pydantic models from `DetectionEngine.analyze_batch()`:

### A. Required UI Severity / Queue Routing
| UI Bucket | `Verdict` Values | `RecommendedAction` Values | Meaning |
|---|---|---|---|
| **HIGH PRIORITY ALERT** | `MALICIOUS` | `HIGH_PRIORITY_ALERT` / `ANALYST_REVIEW` | High-agreement calibrated supervised attack (`attack_category` in `{DOS_DDOS, PORT_SCAN, BRUTE_FORCE, BOTNET, WEB_ATTACK, UNKNOWN_ATTACK}`). |
| **ANALYST REVIEW** | `UNCERTAIN_REVIEW`, `UNKNOWN_OOD` | `ANALYST_REVIEW` | Borderline probability, RF/XGB disagreement, or out-of-distribution flow (NOT confirmed malicious). |
| **MONITOR** | `NORMAL`, `UNUSUAL_BEHAVIOUR` | `LOG_ONLY` (`NORMAL`), `MONITOR` (`UNUSUAL_BEHAVIOUR`) | Benign baseline or local drift / Isolation Forest novelty without supervised attack corroboration. |

### B. Exact `BatchDetectionReport` & `DetectionResult` Fields (Verified in `detection/contracts.py`)
- **`BatchDetectionReport`:** `schema_version: str` (`"2.0.0"`), `bundle_version: str` (`"2.0.0-cic2017-opt-003"`), `generated_at_utc: datetime`, `total_flows: int`, `verdict_counts: dict[str, int]`, `results: list[DetectionResult]`.
- **`DetectionResult`:**
  - Flow metadata: `flow_id: str`, `timestamp_utc: datetime`, `src_ip: str`, `dst_ip: str`, `src_port: int`, `dst_port: int`, `protocol: str`, `host_scope: str`
  - Decision: `verdict: Verdict`, `attack_category: str | None`, `severity: Severity` (`INFO|LOW|MEDIUM|HIGH|CRITICAL`), `recommended_action: RecommendedAction` (`LOG_ONLY|MONITOR|ANALYST_REVIEW|HIGH_PRIORITY_ALERT` — strictly passive, zero auto-blocking)
  - Uncertainty: `calibrated_confidence: float` (`[0, 1]`), `uncertainty_score: float` (`[0, 1]`)
  - **`model_outputs: ModelOutputsSummary`:** `rf_binary_attack_prob`, `xgb_binary_attack_prob`, `weighted_binary_attack_prob`, `rf_multiclass_probs`, `xgb_multiclass_probs`, `weighted_multiclass_probs`, `multiclass_attack_prob`, `isolation_forest_anomaly_score`, `ood_distance_score`, `ood_out_of_range_ratio`, `binary_model_disagreement`, `multiclass_jsd`, `normalized_entropy`, `multiclass_margin`
  - **`baseline_context: BaselineAssessment`:** `host_scope`, `baseline_status` (`WARMING_UP|READY`), `observed_flows`, `warmup_required_flows`, `is_anomalous_drift`, `max_drift_z_score`, `drifted_features`, `updated_baseline`, `note`
  - **`decision_breakdown: DecisionBreakdown`:** `binary_fusion_weights`, `multiclass_fusion_weights`, `triggered_gates`, `reasons`, `passive_only`
  - **`explanation: ShapExplanation | None`:** `model_used`, `target_label`, `base_value`, `top_risk_drivers: list[FeatureContribution]`, `top_mitigating_drivers: list[FeatureContribution]`, `disclaimer` (non-proof epistemic disclaimer).

---

## 3. Preserved Known Limitations (Unresolved)

1. **`BOTNET` Temporal Drift:** CIC-IDS2017 `BOTNET` test `F1 = 0.0000` (`0 / 200` recalled; active C2 in `train` vs zero-payload keepalives in `val`/`test`). Requires representative multi-day/PCAP botnet captures.
2. **CSE-CIC-IDS2018 Generalization:** `candidate_003` binary `F1 = 0.1121`, binary `FPR = 24.06%`; Feature 28 (`src_unique_dst_ports_window`) is `UNSUPPORTED` in standard 2018 ML CSVs (`PSI = 11.54` when set to `1.0`).
3. **Live Byte Semantics (`NOT VERIFIED`):** Training CSVs use `l4_payload_only` bytes whereas `agent/platform_adapter.py` emits `l3_ip_total` bytes; PCAP replay and live capture parity remain `NOT VERIFIED`.
4. **Analyst Review Queue Volume:** `candidate_003` routes `13.87%` of CIC-IDS2017 benign flows and `58.05%` of shifted CSE-CIC-IDS2018 benign flows to `UNCERTAIN_REVIEW` / `UNKNOWN_OOD`.

---

## 4. Exact Files Changed / Added & Recommended Next Actions for Martin

- **Modified Shared File (1):** `data_pipeline/ingestion.py` — streaming `_detect_encoding()` fix for mid-file `cp1252` bytes (zero changes to `detection/`, `agent/`, or `CANONICAL_SCHEMA_HASH`).
- **New Code & Tests:** `training/` (11 modules), `scripts/` (4 CLIs), `tests/` (6 test files, 14 new tests).
- **New Reports:** `AYUSH_DATASET_VALIDATION_REPORT.md`, `AYUSH_MODEL_EVALUATION_REPORT.md`, `AYUSH_FALSE_POSITIVE_ANALYSIS.md`, `AYUSH_CROSS_DATASET_VALIDATION.md`, `AYUSH_OPTIMIZATION_REPORT.md`, `AYUSH_FINAL_ML_HANDOVER.md`, `AYUSH_INTEGRATION_READINESS.md`, `AYUSH_MARTIN_INTEGRATION_PACKAGE.md`, plus the 5 post-ML integration reports created in this step.
- **Recommended Next Actions:**
  1. Review and merge `feature/ayush-model-training` after checking `data_pipeline/ingestion.py`.
  2. Package `models/v2/candidate_003/` (which already contains `preprocessing_metadata.json`) out-of-band alongside the runtime environment (`pip install -r requirements.txt`).
  3. Run `extract_raw_flows_from_pcap()` on a real `.pcap` capture once `scapy` is installed to validate `l3_ip_total` parity before live deployment.
