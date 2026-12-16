# NETSENTINEL AI 2.0 — Phase 1 Independent Technical Audit

**Auditor Role:** Senior ML Engineer, Cybersecurity Software Architect & Python Reviewer  
**Project Lead:** Martin Patel  
**Audit Date:** 2026-12-16  
**Scope:** Independent verification of architecture, `FEATURE_SCHEMA.md`, `INTEGRATION_CONTRACT.md`, `detection/` modules, and `tests/` prior to team module integration.

---

## Status Label Legend

- **VERIFIED:** Implemented, exercised, and confirmed accurate against both code invariants and realistic operational assumptions.
- **PARTIALLY VERIFIED:** Implemented and passing synthetic unit/integration tests, but contains unverified real-world assumptions, calibration/math gaps, or untested edge cases.
- **NOT VERIFIED:** Defined in contracts/architecture or dependent on external datasets/team modules that have not yet been evaluated.
- **FAILED:** Contains an active defect, contradiction, or unsafe behaviour discovered during inspection.

---

## 1. Overall Implementation Status

| Component / Artifact | Location | Status | Summary Assessment |
|---|---|---|---|
| Repository & Dependency Setup | `pyproject.toml`, `requirements.txt`, `README.md` | **VERIFIED** | Clean cross-platform Python 3.11+ layout; installed and tested in `.venv` on Python 3.14.5. |
| Integration Contracts & Protocols | `detection/contracts.py`, `INTEGRATION_CONTRACT.md` | **PARTIALLY VERIFIED** | Typed Pydantic models and `Protocol`s are clean, but `RawNetworkFlow` carries unbounded per-packet lists and `FEATURE_SCHEMA.md` has spec contradictions. |
| Canonical Feature Schema | `FEATURE_SCHEMA.md`, `detection/schema.py` | **PARTIALLY VERIFIED** | 28 ordered features implemented with hash checking, but bounds contradict docs, L2/L3/L4 byte definition is ambiguous, and feature #28 has dataset-skew risk. |
| 5-Model Suite & `ModelManager` | `detection/model_manager.py` | **PARTIALLY VERIFIED** | All 5 models train, calibrate, serialize, and SHA-256 verify on synthetic data; real-dataset accuracy is **NOT VERIFIED** and out-of-range inference crashes batches. |
| `DecisionEngine` | `detection/decision_engine.py` | **PARTIALLY VERIFIED** | Non-blind weights, passive actions, and Isolation Forest != attack invariants hold; **confidence math on `UNCERTAIN_REVIEW` is flawed**, thresholds are heuristic, and OOD correlation checks are missing. |
| `LocalBaselineTracker` | `detection/local_baseline.py` | **PARTIALLY VERIFIED** | SQLite persistence, warm-up suppression, and no global retraining hold; **vulnerable to slow-drip poisoning, unbounded Welford freeze, and 28-query-per-flow SQLite write amplification**. |
| `ShapExplainer` | `detection/explainability.py` | **PARTIALLY VERIFIED** | Produces TreeExplainer attributions with non-proof disclaimer, **but explains uncalibrated tree margins of a single model and gives misleading binary-attack explanations for `UNUSUAL_BEHAVIOUR` / `UNKNOWN_OOD`**. |
| Unified `DetectionEngine` | `detection/detection_engine.py` | **PARTIALLY VERIFIED** | Cleanly orchestrates all subsystems on `ProcessedFlowBatch` and `DataFrame`, but lacks batch-level SHAP optimization and `analyze_batch` silently drops flows if any single row fails bounds checks. |
| Real-World Generalization & Accuracy | *(Requires Ayush + Divy + Vivek)* | **NOT VERIFIED** | Zero evaluation on CIC-IDS2017/2018, UNSW-NB15, or live laptop packet captures has been performed. |

---

## 2. Feature Schema Audit (All 28 Canonical Features)

Inspection of `FEATURE_SCHEMA.md`, `detection/schema.py` (`CANONICAL_FEATURE_SPECS`), and `detection/contracts.py` (`RawNetworkFlow`):

### 2.1 Feature-by-Feature Compatibility Table

| # | Feature Name & Definition | Live Packet Capture Extractable? | Requires Aggregation / Extra Context? | Dataset Availability (CIC-IDS2017/18 vs UNSW-NB15) | Train / Live Calculation Consistency | Status |
|---|---|---|---|---|---|---|
| 1 | `flow_duration_ms`: Elapsed time between first and last packet (ms) | Yes (packet timestamps) | Yes (5-tuple flow table) | CIC: Yes (**µs -> must multiply by `1e-3`**); UNSW: Yes (`dur` in sec -> `1e3`) | High risk of unit mismatch if Divy/ETL forgets µs/s -> ms conversion; docs say max `3.6e6`, code says `86.4e6`. | **PARTIALLY VERIFIED** |
| 2 | `total_fwd_packets`: Initiator -> responder packet count | Yes | Yes (flow direction tracking) | CIC: Yes (`Total Fwd Packets`); UNSW: Yes (`spkts`) | **Mid-stream capture risk:** if capture starts after TCP handshake, first seen packet may be server reply, swapping `fwd` and `bwd`. | **PARTIALLY VERIFIED** |
| 3 | `total_bwd_packets`: Responder -> initiator packet count | Yes | Yes (flow direction tracking) | CIC: Yes (`Total Backward Packets`); UNSW: Yes (`dpkts`) | Same mid-stream direction inversion risk as #2. | **PARTIALLY VERIFIED** |
| 4 | `total_fwd_bytes`: Forward bytes | Yes | Yes (flow state) | CIC: **Payload bytes** (`Total Length of Fwd Packets`); UNSW: **IP+TCP bytes** (`sbytes`) | **CRITICAL AMBIGUITY:** `FEATURE_SCHEMA.md` L27 says `"header + payload or L4 payload, consistent with collector"`. Mixing dataset payload bytes with live wire bytes causes systematic bias. | **FAILED** |
| 5 | `total_bwd_bytes`: Backward bytes | Yes | Yes (flow state) | CIC: Payload; UNSW: IP+TCP bytes (`dbytes`) | Same header-vs-payload ambiguity as #4. | **FAILED** |
| 6 | `flow_bytes_per_sec`: `(fwd_b + bwd_b) / max(dur_s, 1e-3)` | Yes | Yes (flow counters + duration) | CIC: `Flow Bytes/s` (often contains `Infinity`/`NaN` when `dur=0`); UNSW: `rate`/derived | Training ETL must recompute using the exact `max(dur_s, 1e-3)` denominator rather than trusting CIC CSV `Flow Bytes/s`. | **PARTIALLY VERIFIED** |
| 7 | `flow_packets_per_sec`: `(fwd_p + bwd_p) / max(dur_s, 1e-3)` | Yes | Yes (flow counters + duration) | CIC: `Flow Packets/s`; UNSW: `rate` | Same `1e-3` s floor consistency requirement as #6. | **PARTIALLY VERIFIED** |
| 8 | `fwd_packet_len_mean`: Mean forward packet length (bytes) | Yes | Yes (requires packet length accumulator) | CIC: `Fwd Packet Length Mean`; UNSW: `smean` | Affected by header-vs-payload ambiguity (#4). | **PARTIALLY VERIFIED** |
| 9 | `fwd_packet_len_std`: Std dev of forward packet length (bytes) | Yes | Yes (online variance or list) | CIC: `Fwd Packet Length Std`; UNSW: **Missing** | **Population vs sample std (`ddof=0` vs `ddof=1`)** must match; `RawNetworkFlow` stores raw `list[int]` creating memory risk on heavy flows. | **PARTIALLY VERIFIED** |
| 10 | `bwd_packet_len_mean`: Mean backward packet length (bytes) | Yes | Yes | CIC: `Bwd Packet Length Mean`; UNSW: `dmean` | Affected by header-vs-payload ambiguity (#5). | **PARTIALLY VERIFIED** |
| 11 | `bwd_packet_len_std`: Std dev of backward packet length (bytes) | Yes | Yes | CIC: `Bwd Packet Length Std`; UNSW: **Missing** | Same `ddof=0` and memory-list concern as #9. | **PARTIALLY VERIFIED** |
| 12 | `packet_len_min`: Min packet length across flow (bytes) | Yes | Yes | CIC: `Min Packet Length`; UNSW: **Missing** | Directly shifts by 34–54 B if header-vs-payload convention differs between dataset and live capture. | **PARTIALLY VERIFIED** |
| 13 | `packet_len_max`: Max packet length across flow (bytes) | Yes | Yes | CIC: `Max Packet Length`; UNSW: **Missing** | **Live TSO/GSO risk:** Virtual NICs on Windows/Linux/macOS can report coalesced packets `> 65535` bytes or jumbo frames, triggering `SchemaValidationError` (`max=65535.0`). | **PARTIALLY VERIFIED** |
| 14 | `flow_iat_mean_ms`: Mean inter-arrival time across all packets (ms) | Yes | Yes (timestamps) | CIC: `Flow IAT Mean` (µs); UNSW: `sinpkt`/`dinpkt` (separate only) | Clock resolution differences (Windows Npcap vs Linux AF_PACKET) and µs->ms scaling must match. | **PARTIALLY VERIFIED** |
| 15 | `flow_iat_std_ms`: Std dev of all-packet IAT (ms) | Yes | Yes | CIC: `Flow IAT Std` (µs); UNSW: **Missing** | Same `ddof=0`, µs->ms, and `RawNetworkFlow` list memory concern. | **PARTIALLY VERIFIED** |
| 16 | `fwd_iat_mean_ms`: Mean forward IAT (ms) | Yes | Yes | CIC: `Fwd IAT Mean` (µs); UNSW: `sinpkt` (ms) | Consistent if units normalized to ms and direction is accurate. | **PARTIALLY VERIFIED** |
| 17 | `bwd_iat_mean_ms`: Mean backward IAT (ms) | Yes | Yes | CIC: `Bwd IAT Mean` (µs); UNSW: `dinpkt` (ms) | Consistent if units normalized to ms and direction is accurate. | **PARTIALLY VERIFIED** |
| 18 | `syn_flag_ratio`: `syn_count / max(total_packets, 1)` | Yes (TCP only) | Yes (flow counters) | CIC: `SYN Flag Count / total_pkts`; UNSW: **Missing** | Note: `SYN+ACK` packets increment both `syn_count` and `ack_count`; collector & ETL must agree whether `SYN+ACK` counts toward `syn_count`. | **PARTIALLY VERIFIED** |
| 19 | `ack_flag_ratio`: `ack_count / max(total_packets, 1)` | Yes (TCP only) | Yes | CIC: `ACK Flag Count / total_pkts`; UNSW: **Missing** | Consistent for unencrypted L4 headers (TCP flags remain unencrypted even under TLS). | **VERIFIED** |
| 20 | `fin_flag_ratio`: `fin_count / max(total_packets, 1)` | Yes (TCP only) | Yes | CIC: `FIN Flag Count / total_pkts`; UNSW: **Missing** | Consistent for TCP; `0.0` for UDP/QUIC/ICMP. | **VERIFIED** |
| 21 | `rst_flag_ratio`: `rst_count / max(total_packets, 1)` | Yes (TCP only) | Yes | CIC: `RST Flag Count / total_pkts`; UNSW: **Missing** | Consistent for TCP; `0.0` for UDP/ICMP. | **VERIFIED** |
| 22 | `psh_flag_ratio`: `psh_count / max(total_packets, 1)` | Yes (TCP only) | Yes | CIC: `PSH Flag Count / total_pkts`; UNSW: **Missing** | Consistent for TCP; `0.0` for UDP/ICMP. | **VERIFIED** |
| 23 | `down_up_ratio`: `bwd_bytes / max(fwd_bytes, 1.0)` clipped `[0, 1000]` | Yes | Yes | CIC: `Down/Up Ratio` (note: CIC uses **packet** ratio, NOT byte ratio!); UNSW: derivable | **SCHEMA/DATASET TRAP:** CIC-IDS2017 `Down/Up Ratio` is `Bwd Pkts / Fwd Pkts` (integer-floored), whereas `FEATURE_SCHEMA.md` defines byte ratio! Must recompute from byte totals. | **PARTIALLY VERIFIED** |
| 24 | `dst_port_bucket`: `{0: well-known, 1: registered, 2: ephemeral}` | Yes | No (single packet header) | CIC: derivable from `Destination Port` (if present); UNSW: `dsport` | Schema validation checks `[0.0, 2.0]` continuously rather than discrete `{0.0, 1.0, 2.0}`. | **PARTIALLY VERIFIED** |
| 25 | `is_tcp`: `1.0` if TCP else `0.0` | Yes | No | CIC: `Protocol == 6`; UNSW: `proto == 'tcp'` | Validation checks `[0.0, 1.0]` rather than binary `{0.0, 1.0}` and mutual exclusion. | **PARTIALLY VERIFIED** |
| 26 | `is_udp`: `1.0` if UDP else `0.0` | Yes | No | CIC: `Protocol == 17`; UNSW: `proto == 'udp'` | Same as #25. | **PARTIALLY VERIFIED** |
| 27 | `is_icmp`: `1.0` if ICMP/ICMPv6 else `0.0` | Yes | No | CIC: `Protocol == 1/58` (often rare/omitted); UNSW: `proto == 'icmp'` | Same as #25. | **PARTIALLY VERIFIED** |
| 28 | `src_unique_dst_ports_window`: Distinct `dst_port`s per `src_ip` in 60s window | Yes (with stateful collector) | **Yes — Cross-flow 60s rolling state** | **NOT directly present in CIC-IDS2017/2018 or UNSW-NB15 CSVs** | **HIGH TRAINING-SERVING SKEW RISK:** CSV training sets lack `src_ip`+timestamp+port windowing in some splits; cannot be reliably reproduced from pre-aggregated CSVs without raw PCAPs or fallback imputation. | **FAILED** |

### 2.2 Schema & Contract Discrepancies Found
1. **Docs vs Code Bounds Mismatch:** `FEATURE_SCHEMA.md` specifies `[0.0, 3.6e6]` ms for duration/IAT features (`#1, #14–#17`), while `detection/schema.py` (`L82, L95–L98`) sets `86_400_000.0` ms. `FEATURE_SCHEMA.md` specifies `[0.0, inf)` for packet/byte counts and rates (`#2–#7`), while `schema.py` caps at `1e9` / `1e12`.
2. **Unreproducible Feature in Standard CSV Datasets (`#28`):** `src_unique_dst_ports_window` is critical for port-scan detection in live traffic, yet public CSV datasets (CIC-IDS2017/UNSW-NB15) do not provide this 60s cross-flow feature out of the box. Unless training reconstructs it from PCAPs/timestamped flows with `src_ip` and `dst_port`, training and live inference distributions will diverge.
3. **Header vs Payload Byte Definition (`#4–#5, #8–#13`):** Leaving header-included vs L4-payload-only optional in `FEATURE_SCHEMA.md` breaks cross-environment consistency.
4. **CIC-IDS2017 `Down/Up Ratio` Trap (`#23`):** Must be computed from `total_bwd_bytes / max(total_fwd_bytes, 1.0)` during ETL—never copied from CICFlowMeter's packet-based `Down/Up Ratio`.
5. **`RawNetworkFlow` Memory Risk (`contracts.py` L47–L51):** Storing unbounded `list[int]` / `list[float]` per packet for `fwd_packet_lengths`, `bwd_packet_lengths`, `flow_iat_ms`, `fwd_iat_ms`, and `bwd_iat_ms` will exhaust memory on high-volume flows or floods.

---

## 3. Model Implementation Audit

Inspection of `detection/model_manager.py` (`ModelManager`, `IsolationForestDetector`, `OODReferenceStats`, `ClassOODProfile`):

### 3.1 Model-by-Model Verification

| Model Slot | Implementation | Trained or Stub? | Calibration / Normalization | Feature Order & Class Mapping | Serialization & Load | Status |
|---|---|---|---|---|---|---|
| `rf_binary` | `CalibratedClassifierCV(RandomForestClassifier(class_weight="balanced_subsample"), method="sigmoid", cv=safe_cv)` | **Trained** (on synthetic data in tests) | Out-of-fold Platt scaling (`sigmoid`) inside `CalibratedClassifierCV` | Enforces 28-col `validate_feature_matrix`; binary `0=NORMAL, 1=ATTACK` | `joblib` + SHA-256 checksum in `manifest.json` | **PARTIALLY VERIFIED** |
| `xgb_binary` | `CalibratedClassifierCV(XGBClassifier(scale_pos_weight=n_neg/n_pos), method="sigmoid", cv=safe_cv)` | **Trained** (on synthetic data in tests) | Out-of-fold Platt scaling (`sigmoid`) | Enforces 28-col matrix; binary `0=NORMAL, 1=ATTACK` | `joblib` + SHA-256 checksum | **PARTIALLY VERIFIED** |
| `rf_multiclass` | `CalibratedClassifierCV(RandomForestClassifier(class_weight="balanced_subsample"), method="sigmoid", cv=safe_cv)` | **Trained** (on synthetic data in tests) | Per-class OvR Platt scaling + normalization | `_align_multiclass_probs` maps `classes_` to `CANONICAL_CLASSES` | `joblib` + SHA-256 checksum | **PARTIALLY VERIFIED** |
| `xgb_multiclass` | `CalibratedClassifierCV(XGBClassifier(objective="multi:softprob", num_class=6), method="sigmoid", cv=safe_cv)` | **Trained** (on synthetic data in tests) | Per-class OvR Platt scaling + normalization | `_align_multiclass_probs` maps `0..5` to `CANONICAL_CLASSES` | `joblib` + SHA-256 checksum | **PARTIALLY VERIFIED** |
| `isolation_forest` | `IsolationForestDetector` wrapping `IsolationForest(n_estimators=150, contamination=0.02)` fit on `NORMAL` flows only | **Trained** (on synthetic benign data in tests) | Logistic centering around benign `p95` and `iqr` (`predict_anomaly_scores`) | Enforces 28-col matrix | `joblib` + SHA-256 checksum | **PARTIALLY VERIFIED** |

### 3.2 Key Findings on Model Implementation
1. **No Real-Dataset Validation Yet (`NOT VERIFIED`):** All metrics (`ROC-AUC > 0.90`, `PR-AUC > 0.85` observed in `test_model_manager.py`) come from `tests/helpers/synthetic_data.py`. Real-world accuracy, cross-network generalization, and calibration ECE (`expected_calibration_error` defaults to `0.0` in `ModelValidationMetrics` and is never computed in `_compute_validation_metrics`, `model_manager.py` L505–L526) are **NOT VERIFIED**.
2. **Crash on Out-of-Range Live Inputs (`model_manager.py` L536):** `predict_raw()` calls `validate_feature_matrix(X, check_bounds=True)`. If a single benign or malformed packet in a live batch has e.g. `packet_len_max = 65536` (loopback/TSO/GSO) or `flow_duration_ms > 86_400_000`, `SchemaValidationError` aborts the entire batch instead of flagging or clipping that row.
3. **Class Mapping Fragility (`model_manager.py` L364, L429, L543–L544):** If a training dataset lacks one of the 6 canonical classes (e.g., no `BOTNET` samples), `XGBClassifier(num_class=6)` raises a `ValueError` on non-contiguous class IDs (`[0, 1, 2, 3, 5]`). Also, if `rf_multiclass.classes_` contains integers `[0..5]` in a subset, `_align_multiclass_probs` silently maps `str(target_idx)` without checking whether `rf_classes` had gaps.
4. **Serialization Risk Across Environments:** `joblib.dump` relies on Python pickle; loading bundles built under different `scikit-learn`/`xgboost` minor versions can emit warnings or fail. Additionally, `load_bundle(..., verify_checksums=False)` bypasses integrity checks, and `manifest.json` itself has no HMAC/signature.
5. **Unscaled Features in `IsolationForest` & Marginal OOD Stats:** `OODReferenceStats` (`ClassOODProfile.score`, `L91–L100`) checks only marginal per-feature `|x - median| / iqr_scale` and ignores feature correlations (e.g., impossible combinations like `is_tcp=1` and `is_udp=1`, or `total_fwd_packets=500` with `total_fwd_bytes=0`).

---

## 4. Decision Engine Audit

Inspection of `detection/decision_engine.py` (`DecisionEngine.evaluate_flow`) and `detection/contracts.py` (`DecisionPolicy`):

### 4.1 Verified Invariants
- **Non-blind Fusion:** Uses `policy.normalized_binary_weights` and `policy.normalized_multiclass_weights` (`L94–L95`) and logs exact weights in `DecisionBreakdown`.
- **Isolation Forest != Attack:** Elevated `isolation_forest_score` without supervised corroboration cannot enter Gate 2 (`MALICIOUS`); it routes to Gate 4 (`UNUSUAL_BEHAVIOUR`) or Gate 1 (`UNKNOWN_OOD`).
- **Strictly Passive:** Only emits `RecommendedAction` (`LOG_ONLY`, `MONITOR`, `ANALYST_REVIEW`, `HIGH_PRIORITY_ALERT`).

### 4.2 Deficiencies & Edge Cases Found
1. **Confidence Calculation Defect on `UNCERTAIN_REVIEW` (`decision_engine.py` L283):**
   - `confidence = float(np.clip(1.0 - uncertainty_score, 0.05, 0.70))`
   - When both RF and XGB binary models output `0.50` (maximum binary uncertainty) and agree (`binary_disagreement = 0.0`, `multiclass_jsd = 0.0`) with one dominant class around `0.50`, `uncertainty_score` is small (`~0.14`), causing `calibrated_confidence` to hit the cap **`0.70`**. Reporting `0.70` confidence on a 50/50 coin flip is misleading.
   - Similarly, `calibrated_confidence` changes meaning across verdicts: class posterior on `NORMAL`/`MALICIOUS`, anomaly/drift strength on `UNUSUAL_BEHAVIOUR` (`L305`), and `1 - uncertainty_score` on `UNKNOWN_OOD`/`UNCERTAIN_REVIEW`.
2. **All Thresholds Lack Empirical Justification (`contracts.py` L134–L152):**
   - `attack_threshold=0.65`, `multiclass_attack_threshold=0.55`, `review_threshold=0.40`, `max_binary_disagreement=0.35`, `ood_distance_threshold=4.5`, `extreme_ood_override_threshold=8.0`, and `anomaly_score_threshold=0.78` are hand-picked priors awaiting Ayush's threshold optimization.
3. **False-Positive Risk on Heavy Benign Traffic (`OODReferenceStats` Interaction):**
   - Because `OODReferenceStats` takes the minimum distance across *all 6 classes* (`NORMAL` + 5 attack classes), a benign traffic burst (e.g., OS update, video stream, cloud backup) that resembles `DOS_DDOS` or `WEB_ATTACK` in IQR space will have **low** `ood_distance`, bypassing the OOD safety net; if both supervised models also misclassify it above `0.65`, it produces a `MALICIOUS` false positive.
4. **False-Negative / Misrouting Edge Cases:**
   - **High-agreement binary attack with borderline JSD (`decision_engine.py` L202):** If `ood_distance` is moderate (`4.6 >= 4.5`), `rf_binary = 0.90`, `xgb_binary = 0.92`, and `multiclass_jsd = 0.31` (`> 0.30`), `high_agreement_malicious` is `False`. Gate 1 intercepts it as `UNKNOWN_OOD` instead of `UNCERTAIN_REVIEW` or `MALICIOUS`, hiding the strong supervised attack signal.
   - **Sub-review disagreement blind spot:** If `rf_binary = 0.05` and `xgb_binary = 0.39` (`weighted_bin = 0.237 < 0.40`, `disagreement = 0.34 <= 0.35`) and `multiclass_attack_prob = 0.38`, the flow passes straight to `NORMAL` despite one model signaling `~0.39` risk.
5. **Uncalibrated `uncertainty_score` Weights (`L151–L158`):**
   - The linear combination `0.35 * entropy + 0.25 * bin_disagreement + 0.20 * jsd + 0.20 * max(ood_factor, ood_oor)` has not been validated against actual misclassification error rates.

---

## 5. Local Baseline Audit

Inspection of `detection/local_baseline.py` (`LocalBaselineTracker`):

1. **Verified Guarantees:**
   - Persists per-scope stats in SQLite (`WAL` mode, `busy_timeout=5000`, `threading.Lock`).
   - Enforces both flow-count (`min_warmup_flows`) and optional elapsed-time (`min_warmup_seconds`) warm-up gates (`L151–L155`), suppressing drift alerts until ready.
   - Zero references to `ModelManager`; **never** retrains global classifiers.
2. **Slow-Drip Poisoning & Warm-Up Contamination Risks:**
   - `update_if_safe()` (`L214–L219`) accepts any flow classified as `Verdict.NORMAL` with `isolation_forest_score < 0.65` and `ood_distance < 4.0`. A slow, low-profile malicious flow that evades the supervised detector as `NORMAL` can gradually shift the baseline mean and inflate variance.
   - **Warm-up variance inflation (`L260`):** Winsorization (`np.clip(val, mean - 5*scale, mean + 5*scale)`) is only enabled *after* `count >= min_warmup_flows`. An outlier during warm-up (still below `ood_guard_threshold=4.0` and `iso=0.65`) permanently inflates `m2`.
3. **Unbounded Welford Freeze (`L265–L269`):**
   - Because `count` grows monotonically forever (`new_mean = mean + delta / new_count`), after weeks of operation (`count > 100,000`), `1 / new_count` becomes negligible. The baseline effectively **freezes** and cannot adapt to legitimate long-term changes (e.g., moving from home Wi-Fi to corporate LAN or upgrading ISP bandwidth), causing persistent `UNUSUAL_BEHAVIOUR` false alarms unless the user manually calls `reset_scope()`. An exponentially weighted moving average (EWMA) or sliding decay is needed.
4. **SQLite Write Amplification (`L247–L287`):**
   - `update_if_safe()` executes 2 `SELECT`s, 28 individual `UPDATE`/`INSERT` queries, and 1 synchronous `commit()` **per individual NORMAL flow**. Under high packet/flow rates (e.g., 200+ flows/s), this creates ~5,600+ SQLite writes/s and disk fsync contention. Batching updates per `analyze_batch()` in one transaction would eliminate this bottleneck.
5. **No `host_scope` Cardinality Limit:** High-cardinality scope names can grow the SQLite DB without bound.

---

## 6. Explainability Audit

Inspection of `detection/explainability.py` (`ShapExplainer`, `SHAP_NON_PROOF_DISCLAIMER`):

1. **Verified Behaviour:**
   - Correctly handles SHAP 0.45+ / 0.54.1 output shapes across RF binary `(N, F, 2)`, RF multiclass `(N, F, C)`, XGBoost binary `(N, F)`, and XGBoost multiclass `(N, F, C)` (`_extract_class_shap_vector`, `L31–L60`).
   - Every `ShapExplanation` carries `SHAP_NON_PROOF_DISCLAIMER` (`L24–L28`).
2. **Misleading Explanations on `UNUSUAL_BEHAVIOUR` and `UNKNOWN_OOD` (`L78–L104`):**
   - `_select_model_for_target()` falls back to `xgb_binary` (or `rf_binary`) `"ATTACK"` risk whenever `verdict` is not `MALICIOUS` with a known category.
   - Consequently, when `DecisionEngine` flags a flow as `UNUSUAL_BEHAVIOUR` (driven by Isolation Forest or Local Baseline drift) or `UNKNOWN_OOD` (driven by `OODReferenceStats`), `DetectionEngine` (`L152–L158`) runs `ShapExplainer` on **`xgb_binary`**, which predicted **low attack probability**! Showing `xgb_binary` SHAP drivers when the alert was actually caused by Isolation Forest or baseline drift is misleading to analysts.
3. **Uncalibrated Margin vs Calibrated Probability Gap:**
   - `TreeExplainer` explains the *base tree estimator's* uncalibrated output (`XGBClassifier` log-odds or `RandomForestClassifier` leaf proportions) averaged across `CalibratedClassifierCV` folds, **not** the final calibrated probability or the weighted ensemble output (`rf + xgb`).
4. **Single-Model Attribution:**
   - Only explains whichever single model (`xgb_*` vs `rf_*`) has the higher weight in `DecisionPolicy`, ignoring the second model's contribution even in `UNCERTAIN_REVIEW` disagreement cases where explaining *both* models' divergence is what the analyst actually needs.
5. **Per-Flow Calling Overhead:**
   - `DetectionEngine.analyze_batch()` invokes `explain_flow()` inside a Python per-flow loop rather than vectorizing `TreeExplainer.shap_values(X_flagged)` across flagged rows in the batch.

---

## 7. Testing Audit

### 7.1 Exact Observed Test Results
Command executed on Windows (`Python 3.14.5`, `pytest 9.2.0`):
```text
.\.venv\Scripts\python.exe -m pytest -v --durations=10
```
Result: **`16 passed in 9.28s`** (0 failed, 0 skipped).  
*(No code edits were made during this audit; all 16 existing tests ran truthfully against the current codebase.)*

| Test File | Tests | Outcome | Truthfulness / Scope Assessment |
|---|---|---|---|
| `tests/test_schema_and_contracts.py` | 4 | **4 PASSED** | Verifies schema hash, NaN/bounds rejection, policy validation, and `Protocol` compliance with mock adapters. |
| `tests/test_model_manager.py` | 3 | **3 PASSED** | Trains all 5 models on synthetic flows, verifies shapes/sums, save/load, SHA-256 tamper detection, and policy updates. |
| `tests/test_decision_engine.py` | 5 | **5 PASSED** | Deterministic unit checks on synthetic probability inputs for all 5 verdicts and non-blind weights. |
| `tests/test_local_baseline.py` | 2 | **2 PASSED** | Verifies SQLite persistence across restarts, count/time warm-up suppression, drift detection, and anti-poisoning guards. |
| `tests/test_explainability.py` | 1 | **1 PASSED** | Checks SHAP driver format & disclaimer on `DOS_DDOS`, `PORT_SCAN`, and `NORMAL` flows via XGBoost paths. |
| `tests/test_detection_engine_integration.py` | 1 | **1 PASSED** | End-to-end synthetic flow batch covering `NORMAL`, 5 attack classes, `UNKNOWN_OOD`, and drifted flow (`in {UNUSUAL_BEHAVIOUR, UNKNOWN_OOD}`). |

### 7.2 Missing Edge Cases, Untested Scenarios & Operational Risks
1. **Synthetic Data Bias:** All ML tests rely on `tests/helpers/synthetic_data.py` with cleanly separated synthetic distributions; real-world noise, encrypted traffic, NAT, VPNs, and class overlap are completely untested.
2. **Untested Code Paths:**
   - `ShapExplainer.explain_batch()` is untested.
   - `rf_binary` and `rf_multiclass` SHAP code paths (when `rf_weight > xgb_weight`) are untested.
   - SHAP additivity (`base_value + sum(shap_values) == model_margin`) is never asserted.
   - `DetectionEngine` with `baseline_tracker=None`, `explain_mode="all"`, `explain_mode="none"`, and invalid `DataFrame` / `ProcessedFlowBatch` inputs is untested.
   - `LocalBaselineTracker.reset_scope()`, multi-scope isolation, post-warmup winsorization (`L260–L263`), `min_drifted_features > 1`, and concurrent multi-threaded SQLite contention are untested.
   - `ModelManager` missing `manifest.json`, missing `.joblib`, corrupted `.joblib`, and missing-class training sets are untested.
   - End-to-end `UNCERTAIN_REVIEW` and strict `UNUSUAL_BEHAVIOUR` (pure Isolation Forest novelty without OOD) are untested in `test_detection_engine_integration.py` (`L116` accepts either `UNUSUAL_BEHAVIOUR` or `UNKNOWN_OOD`).
3. **OS-Specific Risks:**
   - **Windows SQLite File Locking:** If a caller forgets `baseline.close()`, Windows prevents deleting or replacing the `.db` / `-wal` / `-shm` files (`PermissionError`).
   - **Cross-Platform Capture Differences:** TCP segmentation offload (TSO/GSO/LRO) on Windows/Linux/macOS NICs can produce virtual packets exceeding `65535` bytes, triggering `SchemaValidationError` in `predict_raw`.
   - **Multiprocessing Overhead:** `TrainingConfig.n_jobs` defaults to `1`; increasing it on Windows incurs heavy process-spawn overhead.
4. **Performance / Memory Risks:**
   - No latency or throughput benchmarks exist. `LocalBaselineTracker` performs 28 SQLite `UPDATE`s + `commit()` per normal flow, and `DetectionEngine` runs `TreeExplainer` one flow at a time.

---

## 8. Critical Issues Ranked by Severity

| Rank | Severity | Component | Issue & Impact |
|---|---|---|---|
| 1 | **CRITICAL** | `FEATURE_SCHEMA.md` / `RawNetworkFlow` | **Ambiguous header vs L4 payload byte definition (`#4–#5, #8–#13`) & unreproducible `src_unique_dst_ports_window` (`#28`) in standard CSV datasets:** Causes silent training-vs-live feature distribution skew across Vivek, Divy, and Martin's models. |
| 2 | **HIGH** | `detection/model_manager.py` (`L536`) & `detection/schema.py` | **Batch-crashing strict bounds check at inference (`check_bounds=True`):** A single jumbo/TSO-coalesced packet (`> 65535` bytes) or long-lived flow crashes the entire batch with `SchemaValidationError` instead of clamping/quarantining the row. |
| 3 | **HIGH** | `detection/explainability.py` (`L78–L104`) | **Misleading SHAP explanations for `UNUSUAL_BEHAVIOUR` and `UNKNOWN_OOD`:** Explains `xgb_binary` (which predicted low attack probability) instead of explaining Isolation Forest, OOD feature distance, or local baseline drift drivers. |
| 4 | **HIGH** | `detection/decision_engine.py` (`L283`) | **Confidence calculation flaw on `UNCERTAIN_REVIEW` & threshold uncalibration:** A 50/50 coin flip where RF and XGB agree (`0.50` / `0.50`) yields `calibrated_confidence = 0.70`, and all `DecisionPolicy` thresholds are uncalibrated heuristic defaults. |
| 5 | **HIGH** | `detection/local_baseline.py` (`L247–L287`) | **Per-flow SQLite write amplification (28 queries + commit per flow) & unbounded Welford freeze:** Creates severe disk I/O bottlenecks under bursty traffic and freezes adaptation once `count` grows large, while warm-up lacks outlier winsorization. |
| 6 | **MEDIUM** | `detection/contracts.py` (`L47–L51`) | **Unbounded per-packet lists in `RawNetworkFlow`:** Passing full `fwd_packet_lengths` / `flow_iat_ms` lists for flood flows risks high memory usage between Vivek's collector and Divy's preprocessor. |
| 7 | **MEDIUM** | `detection/model_manager.py` & `detection/schema.py` | **Marginal-only OOD checks & schema doc/code mismatches:** `OODReferenceStats` ignores joint feature correlations, `schema.py` bounds (`86.4e6` ms) mismatch `FEATURE_SCHEMA.md` (`3.6e6` ms), discrete flags aren't enforced, and `expected_calibration_error` is hardcoded to `0.0`. |
| 8 | **MEDIUM** | `detection/model_manager.py` (`L364, L429`) | **Missing-class training failure & unsigned `manifest.json`:** `XGBClassifier(num_class=6)` fails if any training split lacks one of the 6 canonical classes, and `joblib` deserialization lacks cryptographic manifest signing. |
| 9 | **LOW** | `detection/detection_engine.py` | **Per-flow `TreeExplainer` loop:** Explaining flagged flows individually instead of batching `shap_values(X_flagged)` adds avoidable CPU latency. |

---

## 9. Required Fixes Before Integration

1. **Lock Canonical Byte & Flow-Direction Semantics (Martin + Vivek + Divy):**
   - Explicitly standardize `total_fwd_bytes`, `total_bwd_bytes`, and `packet_len_*` as **IP-layer total bytes (L3 header + L4 header + payload, excluding L2 Ethernet)**—or L4 payload bytes—consistently across both dataset ETL and live capture, and remove the `"or"` ambiguity in `FEATURE_SCHEMA.md`.
   - Define how `src_unique_dst_ports_window` (`#28`) is computed identically in training datasets (or provide a documented fallback / PCAP-recomputation pipeline) and specify mid-stream flow direction rules.
   - Align `FEATURE_SCHEMA.md` and `detection/schema.py` bounds (`flow_duration_ms`, rates) and enforce discrete `{0, 1}` / `{0, 1, 2}` checks on indicator/bucket columns.
2. **Replace Per-Packet Lists in `RawNetworkFlow` with Running Aggregates (Martin + Vivek + Divy):**
   - Replace unbounded `list[int]` / `list[float]` fields in `RawNetworkFlow` with fixed-size summary counters (`sum`, `sum_sq`, `min`, `max`, `count` or precomputed mean/std/min/max) so collector memory stays $O(1)$ per flow.
3. **Graceful Inference Handling for Physical Out-of-Range Flows (`ModelManager` / `DetectionEngine`):**
   - Instead of crashing an entire batch on `packet_len_max > 65535` (TSO/GSO), clamp or isolate offending rows and route them to `UNKNOWN_OOD` / `SchemaValidationError` per-flow diagnostics.
4. **Fix `DecisionEngine` Confidence Math & `OODReferenceStats` Correlation Blindness:**
   - Fix `UNCERTAIN_REVIEW` confidence formula so `0.50` probability yields low confidence (`~0.0–0.2`), unify `calibrated_confidence` semantics across verdicts, and add correlation/invariant OOD checks (e.g., protocol mutual exclusion, zero-byte packet checks).
   - Hand off real-dataset evaluation to **Ayush** to compute genuine ECE, PR-AUC, and empirically optimized `DecisionPolicy` thresholds.
5. **Fix `ShapExplainer` Routing for `UNUSUAL_BEHAVIOUR` & `UNKNOWN_OOD`:**
   - When verdict is `UNUSUAL_BEHAVIOUR` or `UNKNOWN_OOD`, return local-drift z-score drivers / OOD feature-deviation drivers (and/or Isolation Forest path attributions) rather than misleading `xgb_binary` attack attributions; also support batched SHAP evaluation and dual-model attributions on `UNCERTAIN_REVIEW`.
6. **Optimize `LocalBaselineTracker` SQLite Writes & Adaptation Decay:**
   - Batch SQLite baseline updates once per `analyze_batch()` in a single transaction, enable decayed/EWMA or capped-weight updates so the baseline doesn't freeze permanently, and apply robust median/MAD warm-up protection.
7. **Expand Unit & Real-Dataset Tests:**
   - Add tests for RF SHAP paths, SHAP additivity, `explain_batch()`, `LocalBaselineTracker` concurrency/reset/multi-scope, corrupted `.joblib` handling, and real CIC-IDS2017/2018 benchmark validation once Divy & Ayush integrate.

---

## 10. Components Ready for Team Integration

| Component / Interface | Readiness Status | Notes for Teammates |
|---|---|---|
| `detection/contracts.py` (`CollectorProtocol`, `PreprocessorProtocol`, `EvaluatorProtocol`, `DashboardConsumerProtocol`, `BatchDetectionReport`, `DetectionResult`) | **PARTIALLY VERIFIED** — *Ready for interface alignment; freeze `RawNetworkFlow` list->summary change before Vivek/Divy code against it.* | **Krish** can safely build the Streamlit dashboard against `BatchDetectionReport` / `DetectionResult` now. **Ayush** can build against `EvaluatorProtocol` and `DecisionPolicy` now. **Vivek & Divy** must resolve issues #1 and #2 in Section 9 before locking `RawNetworkFlow` and `#28`. |
| `detection/schema.py` & `FEATURE_SCHEMA.md` | **PARTIALLY VERIFIED** — *Blocked on byte-level & feature #28 alignment.* | Needs doc/code bound synchronization and header-vs-payload resolution. |
| `detection/model_manager.py` | **PARTIALLY VERIFIED** — *API ready for Ayush's training/evaluation harness; NOT ready for production deployment.* | Bundle format (`manifest.json`, SHA-256 verification) is ready for Ayush; requires real-dataset training, ECE calculation, and graceful out-of-range inference handling. |
| `detection/decision_engine.py` | **PARTIALLY VERIFIED** — *Architecture ready; requires confidence fix & empirical threshold tuning by Ayush.* | Safe passive-only structure; `UNCERTAIN_REVIEW` confidence formula and thresholds must be updated before production use. |
| `detection/local_baseline.py` | **PARTIALLY VERIFIED** — *Not yet ready for high-throughput live traffic.* | Requires batched SQLite transactions and EWMA/decay adaptation before connecting to Vivek's live collector. |
| `detection/explainability.py` | **PARTIALLY VERIFIED** — *Usable for `MALICIOUS` dashboard previews by Krish; requires OOD/anomaly driver routing before production.* | Safe disclaimer present; needs non-attack verdict attribution routing and batched SHAP execution. |
| `detection/detection_engine.py` | **PARTIALLY VERIFIED** — *Ready for synthetic/offline integration testing by Krish & Ayush; not ready for production live capture.* | Orchestration contract (`analyze_batch`, `analyze_single`) is stable for downstream UI integration. |

---

## 11. Phase 1 Remediation Verification Addendum

Following the independent audit above, all code-level and contract-level defects identified in Sections 8–9 were remediated and re-verified on `2026-12-16`:

| Audit Issue | Remediation Applied | Verification |
|---|---|---|
| **#1 (CRITICAL):** Ambiguous byte definition, schema doc/code bounds mismatch, & Feature #28 skew | Locked IP-layer byte semantics (`L3+L4+payload`), synchronized `86,400,000.0` ms duration bounds, documented PCAP-replay / tabular-imputation protocol for Feature #28 in `FEATURE_SCHEMA.md`, and enforced discrete `{0,1,2}` / `{0,1}` & mutually exclusive protocol checks in `detection/schema.py` (`validate_row_bounds`). | **VERIFIED** (`tests/test_schema_and_contracts.py`) |
| **#2 (HIGH):** Batch-crashing strict bounds check at inference | Updated `ModelManager.predict_raw(..., check_bounds=False)` and added per-row quarantine in `DetectionEngine.analyze_batch()` so out-of-range / NaN / invalid-protocol rows route cleanly to `UNKNOWN_OOD` (`INVALID_ROW_SCHEMA_REJECTION`) without aborting valid rows. | **VERIFIED** (`tests/test_detection_engine_integration.py::test_invalid_row_quarantine_and_engine_modes`) |
| **#3 (HIGH):** Misleading SHAP attack attributions on `UNUSUAL_BEHAVIOUR` & `UNKNOWN_OOD` | Bypassed tree attack attribution on `UNUSUAL_BEHAVIOUR` and `UNKNOWN_OOD` in `detection/explainability.py`, returning truthful `local_baseline_drift_diagnostics` or `ood_reference_diagnostics` with top deviating features from `OODReferenceStats.top_deviating_features()`. | **VERIFIED** (`tests/test_explainability.py`, `tests/test_detection_engine_integration.py`) |
| **#4 (HIGH):** Flawed `UNCERTAIN_REVIEW` confidence on 50/50 predictions | Reworked `uncertainty_score` (adding `binary_margin_uncertainty`) and `UNCERTAIN_REVIEW` confidence calculation in `detection/decision_engine.py` so a 50/50 prediction yields low confidence (`<= 0.10`), plus explicit audit-trail reason when OOD intersects supervised divergence. | **VERIFIED** (`tests/test_decision_engine.py`) |
| **#5 (HIGH):** Per-flow SQLite write amplification & unbounded Welford freeze | Implemented in-memory per-scope batching + `executemany` single-transaction commits in `LocalBaselineTracker.update_batch_if_safe()`, smooth Welford-to-EWMA transition at `max_sample_count`, and warm-up winsorization. | **VERIFIED** (`tests/test_local_baseline.py::test_batched_ewma_adaptation_multi_scope_and_reset`) |
| **#6 (MEDIUM):** Unbounded per-packet lists in `RawNetworkFlow` | Replaced raw packet/IAT lists in `detection/contracts.py` (`RawNetworkFlow`) with fixed O(1) running summary accumulators and updated `INTEGRATION_CONTRACT.md`. | **VERIFIED** (`tests/test_schema_and_contracts.py`) |
| **#7 (MEDIUM):** Missing ECE metric & marginal-only OOD checks | Implemented genuine 10-bin binary & top-label multiclass Expected Calibration Error (ECE) in `ModelManager._compute_validation_metrics()` and added cross-feature structural invariant penalties (`packet_len_min > packet_len_max`, non-zero packets with zero IP bytes, non-TCP flows with TCP flags) in `OODReferenceStats`. | **VERIFIED** (`tests/test_model_manager.py`) |
| **#8 (MEDIUM):** Missing-class XGBoost training failure & deserialization error handling | Remapped present training classes to contiguous `0..K-1` for `xgb_multiclass`, persisted class maps in `manifest.json`, and wrapped `joblib.load` failures in `ModelIntegrityError`. | **VERIFIED** (`tests/test_model_manager.py::test_missing_class_training_and_bundle_roundtrip`, `test_bundle_integrity_missing_and_corrupted_artifacts`) |
| **#9 (LOW):** Per-flow SHAP loop overhead | Vectorized `ShapExplainer.explain_batch()` by grouping flows per `(model_slot, class_idx, target_label)` and wired `DetectionEngine.analyze_batch()` to invoke it in one batched pass. | **VERIFIED** (`tests/test_explainability.py`, `tests/test_detection_engine_integration.py`) |

### Post-Remediation Verification Result
- **Test Suite:** `.\.venv\Scripts\python.exe -m pytest -v --durations=10` -> **`23 passed in 13.14s`** (0 failed, 0 skipped).
- **End-to-End Synthetic Demo:** `.\.venv\Scripts\python.exe scripts\demo_synthetic_pipeline.py` -> Exited `0` cleanly.
- **Remaining External Dependency (`NOT VERIFIED`):** Real-world accuracy, empirical calibration/ECE on real captures, and production `DecisionPolicy` thresholds remain pending integration with **Vivek** (live collector), **Divy** (CIC-IDS2017/2018 & UNSW-NB15 ETL), and **Ayush** (held-out evaluation & threshold optimization).
