# NETSENTINEL AI 2.0 — Team Integration Contract

**Coordinator & System Architect:** Martin Patel  
**Contract Version:** `2.0.0`

This document defines the strict module boundaries, data contracts, Python `Protocol` interfaces, and error-handling expectations connecting all five independent workstreams.

---

## 1. Team Ownership Matrix (Strict Non-Duplication Rule)

| Team Member | Assigned Subsystem | Responsibilities | Does NOT Implement |
|---|---|---|---|
| **Vivek** | Network Collector (`agent/`) | Cross-platform packet/flow capture, bidirectional flow assembly, rolling port-count window, emits `RawNetworkFlow` | ML inference, feature scaling, Streamlit UI |
| **Krish** | Dataset Engineering, Feature Engineering & Preprocessing (`data_pipeline/`) | Dataset ETL/splitting/monitoring/OOD stats, transforms `RawNetworkFlow` -> sanitized 28-feature `ProcessedFlowBatch` matching `FEATURE_SCHEMA.md` | Packet capture, model training, decision rules |
| **Martin Patel** | Architecture & Central ML Detection Engine (`detection/`) | `detection/` package, 5 ML/anomaly models, `ModelManager`, `DecisionEngine`, `LocalBaselineTracker`, `ShapExplainer`, integration contracts | Live packet sniffer, full dataset ETL, threshold search harness, Streamlit UI |
| **Ayush** | Model Evaluation & Threshold Optimization | Evaluates model bundles on held-out/cross-environment datasets, calibrates probabilities, tunes `DecisionPolicy` weights & thresholds | Live detection engine, local SQLite baseline |
| **Divy** | Streamlit Dashboard & Packaging | Consumes `DetectionResult` stream / alert store, renders alerts, verdicts, uncertainty & SHAP drivers, packages app for Win/Linux/macOS | ML models, decision math, packet capture |

---

## 2. Standardized Data Contracts (`detection/contracts.py`)

### 2.1 Collector -> Preprocessor (`RawNetworkFlow`)
Vivek's collector (`agent.NetworkCollector` / `agent.FlowAggregator`) emits `RawNetworkFlow` records containing:
- `flow_id: str` (UUID or deterministic 5-tuple+start hash)
- `timestamp_utc: datetime`
- `src_ip: str`, `dst_ip: str`, `src_port: int`, `dst_port: int`, `protocol: str` (`"TCP"|"UDP"|"ICMP"|"OTHER"`)
- `interface_name: str` (optional, cross-platform NIC identifier)
- Raw bidirectional packet/byte/IAT/TCP-flag counters using **O(1) running summary accumulators** (mean/std/min/max, no unbounded per-packet lists), IP-layer byte totals (`L3+L4+payload`), and rolling `src_unique_dst_ports_window: int`

### 2.2 Preprocessor -> Detection Engine (`ProcessedFlowBatch`)
Krish's preprocessor (`data_pipeline.FlowPreprocessor`) implements `PreprocessorProtocol.transform(flows: Sequence[RawNetworkFlow]) -> ProcessedFlowBatch`:
- `schema_version: str` (must equal `"2.0.0"`)
- `schema_hash: str` (must match `CANONICAL_SCHEMA_HASH`)
- `records: list[FlowMetadata]` (preserving `flow_id`, `timestamp_utc`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `host_scope`)
- `features: list[list[float]]` or validated `(N, 28)` finite `float64` matrix aligned column-for-column with `CANONICAL_FEATURE_NAMES`.
- **Empty-batch handling:** `PreprocessorProtocol.transform([])` (and batches where every row is rejected by preprocessing policy) returns an empty `ProcessedFlowBatch(records=[], features=[])` preserving `schema_version` and `schema_hash`. Because `DetectionEngine.analyze_batch()` raises `SchemaValidationError` on 0-row batches, callers **must** check `if batch.records:` before invoking `analyze_batch()`.

*Direct convenience:* `DetectionEngine.analyze_batch()` accepts either a `ProcessedFlowBatch` OR a `pandas.DataFrame` with canonical columns + optional metadata for testing and offline evaluation.

### 2.3 Evaluation -> Detection Engine (`DecisionPolicy` & `ModelPerformanceMetadata`)
Ayush's evaluation pipeline implements `EvaluatorProtocol` and supplies/updates `DecisionPolicy`:
- `rf_binary_weight: float`, `xgb_binary_weight: float` (normalized validated weights, e.g., proportional to PR-AUC / Brier skill — never hardcoded equal blind averaging unless validated equal)
- `rf_multiclass_weight: float`, `xgb_multiclass_weight: float`
- `attack_threshold: float` (calibrated binary attack cutoff)
- `multiclass_attack_threshold: float` (calibrated `1 - P(NORMAL)` cutoff)
- `review_threshold: float` (lower threshold triggering `UNCERTAIN_REVIEW`)
- `category_min_confidence: float` (below this, confirmed attack gets `UNKNOWN_ATTACK`)
- `max_binary_disagreement: float` (maximum allowed `|P_rf_bin - P_xgb_bin|`)
- `max_multiclass_jsd: float` (maximum allowed Jensen-Shannon divergence between RF and XGB multiclass distributions)
- `max_multiclass_entropy: float` (normalized Shannon entropy `[0, 1]` gate)
- `anomaly_score_threshold: float` (Isolation Forest normalized threshold `[0, 1]`)
- `ood_distance_threshold: float` (robust training-space OOD score threshold)
- `local_drift_z_threshold: float` (SQLite local baseline z-score threshold)

### 2.4 Detection Engine -> Dashboard (`DetectionResult` & `BatchDetectionReport`)
Martin's `DetectionEngine` returns `BatchDetectionReport` containing a `DetectionResult` per flow for Divy's dashboard:
- `flow_id: str`, `timestamp_utc: datetime`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`
- `verdict: Verdict` (`NORMAL`, `MALICIOUS`, `UNUSUAL_BEHAVIOUR`, `UNKNOWN_OOD`, `UNCERTAIN_REVIEW`)
- `attack_category: str | None` (`DOS_DDOS`, `PORT_SCAN`, `BRUTE_FORCE`, `BOTNET`, `WEB_ATTACK`, `UNKNOWN_ATTACK`, or `None`)
- `severity: Severity` (`INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
- `recommended_action: RecommendedAction` (strictly passive: `LOG_ONLY`, `MONITOR`, `ANALYST_REVIEW`, `HIGH_PRIORITY_ALERT`)
- `calibrated_confidence: float` (`[0.0, 1.0]`)
- `uncertainty_score: float` (`[0.0, 1.0]`)
- `model_outputs: ModelOutputsSummary` (individual calibrated RF/XGB binary & multiclass scores, Isolation Forest score, OOD score, agreement metrics)
- `baseline_context: BaselineAssessment` (`WARMING_UP` | `READY`, drift z-score, top drifted features, baseline update status)
- `decision_breakdown: DecisionBreakdown` (human-readable reasons and rule flags explaining *why* the verdict was chosen)
- `explanation: ShapExplanation | None` (top positive/negative feature drivers + non-proof disclaimer)

---

## 3. Model Bundle Storage Contract (`models/<bundle_version>/`)

`ModelManager` reads and writes self-contained, versioned model directories:
```text
models/<bundle_version>/
├── manifest.json             # Schema version/hash, class labels, model metrics, DecisionPolicy
├── ood_stats.json            # Per-feature benign medians, IQR scales, valid min/max bounds
├── rf_binary.joblib          # CalibratedClassifierCV wrapping RandomForestClassifier
├── xgb_binary.joblib         # CalibratedClassifierCV wrapping XGBClassifier
├── rf_multiclass.joblib      # CalibratedClassifierCV wrapping RandomForestClassifier
├── xgb_multiclass.joblib     # CalibratedClassifierCV wrapping XGBClassifier
└── isolation_forest.joblib   # IsolationForest + benign quantile score normalizer
```
`manifest.json` records SHA-256 checksums for every `.joblib` and `.json` artifact so corrupted or tampered bundles fail loudly on load.

---

## 4. Non-Negotiable Safety & Correctness Invariants

1. **No Auto-Blocking:** `RecommendedAction` contains zero active enforcement commands.
2. **No Blind Averaging:** `DecisionPolicy` weights and disagreement gates must be explicitly applied and recorded in `DecisionBreakdown`.
3. **Isolation Forest != Attack:** An elevated `isolation_forest_score` alone cannot produce `Verdict.MALICIOUS`.
4. **No Unverified Retraining:** `LocalBaselineTracker` never calls `.fit()` on supervised classifiers or mutates `models/`.
5. **SHAP Disclaimer:** Every `ShapExplanation` carries `disclaimer` clarifying statistical attribution vs causal proof.
