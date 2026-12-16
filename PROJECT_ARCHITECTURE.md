# NETSENTINEL AI 2.0 — Project Architecture

**Project Lead & System Architect:** Martin Patel  
**Version:** 2.0.0  
**Scope:** Adaptive, locally operated, cross-platform Network Intrusion Detection System (Windows, Linux, macOS).

---

## 1. Architectural Vision & Design Principles

NETSENTINEL AI 2.0 is built **completely from scratch** as a modular, passive-monitoring Network Intrusion Detection System (NIDS) designed to run locally on standard user laptops (Windows, Linux, macOS) without cloud dependencies.

### Core Principles
1. **Cross-Platform Portability:** Pure Python (`>=3.11`), standard SQLite persistence, `pathlib`-based paths, and OS-agnostic flow statistics. No Windows-only or Linux-only kernel hooks inside the detection core.
2. **Passive Security Posture (No Auto-Blocking):** The detection and decision engines **never** modify firewall rules, drop packets, or terminate connections automatically. All outputs are advisory (`LOG_ONLY`, `MONITOR`, `ANALYST_REVIEW`, `HIGH_PRIORITY_ALERT`).
3. **Strict Separation of Responsibilities:** Five independent workstreams communicate exclusively through versioned contracts (`detection/contracts.py`, `FEATURE_SCHEMA.md`, `INTEGRATION_CONTRACT.md`).
4. **Epistemic Humility & Calibration:**
   - Supervised probabilities are post-hoc calibrated (Platt/sigmoid or isotonic calibration) before fusion.
   - Models are **not** blindly averaged; fusion uses validated performance weights and explicit inter-model agreement checks supplied via `DecisionPolicy`.
   - Unsupervised Isolation Forest anomalies are **not** assumed to be attacks; they differentiate *unusual behaviour* and *unknown/OOD traffic* from confirmed attacks.
   - SHAP attributions explain which features drove a statistical prediction and explicitly disclaim causal proof of an attack.
   - Local behavioural adaptation uses an isolated, SQLite-backed baseline with a safe warm-up phase and anti-poisoning guard—and **never** retrains global classifiers on unverified local traffic.

---

## 2. Five-Layer System Architecture

```text
+-----------------------------------------------------------------------------+
| LAYER 1: NETWORK COLLECTION (Owner: Vivek)                                  |
| - Cross-platform packet/flow capture -> RawNetworkFlow                      |
+-----------------------------------------------------------------------------+
                                      |
                                      v  (RawNetworkFlow)
+-----------------------------------------------------------------------------+
| LAYER 2: FEATURE ENGINEERING & PREPROCESSING (Owner: Divy)                  |
| - Normalization, sanitization, rolling window stats -> ProcessedFlowBatch   |
| - Strictly conforms to FEATURE_SCHEMA.md (schema v2.0.0, 28 features)       |
+-----------------------------------------------------------------------------+
                                      |
                                      v  (ProcessedFlowBatch)
+-----------------------------------------------------------------------------+
| LAYER 3: CENTRAL ML DETECTION & DECISION ENGINE (Owner: Martin Patel)       |
|                                                                             |
|  +---------------------------+     +-------------------------------------+  |
|  | detection/model_manager.py|     | detection/local_baseline.py (SQLite)|  |
|  | - RF Binary (Calibrated)  |     | - Safe Warm-Up Gate                 |  |
|  | - RF Multiclass (Calib.)  |     | - Anti-Poisoning Normal-Only Update |  |
|  | - XGB Binary (Calibrated) |     | - Host/Environment Drift Z-Scores   |  |
|  | - XGB Multiclass (Calib.) |     +-------------------------------------+  |
|  | - Isolation Forest        |                        |                     |
|  | - Training OOD Stats      |                        v                     |
|  +-------------+-------------+     +-------------------------------------+  |
|                |                   | detection/decision_engine.py        |  |
|                +------------------>| - Validated-Weight Prob Fusion      |  |
|                                    | - Inter-Model Agreement Checks      |  |
|  +---------------------------+     | - Uncertainty & OOD Gates           |  |
|  | detection/explainability  |<----| - 5-State Verdict Assignment        |  |
|  | - SHAP TreeExplainer      |     +-------------------------------------+  |
|  | - Top Risk/Mitigating     |                        |                     |
|  | - Non-Proof Disclaimer    |                        v                     |
|  +---------------------------+     +-------------------------------------+  |
|                                    | detection/detection_engine.py       |  |
|                                    | - Unified Batch/Single Orchestrator |  |
|                                    +-------------------------------------+  |
+-----------------------------------------------------------------------------+
          ^                                             |
          | (DecisionPolicy & Calibrated Weights)       v (DetectionResult)
+----------------------------------+    +-------------------------------------+
| LAYER 4: EVALUATION & THRESHOLD  |    | LAYER 5: DASHBOARD & PACKAGING      |
| OPTIMIZATION (Owner: Ayush)      |    | (Owner: Krish)                      |
| - Cross-env metrics, PR/ROC      |    | - Streamlit UI, SQLite alert view   |
| - Calibration & threshold tuning |    | - Cross-platform app packaging      |
+----------------------------------+    +-------------------------------------+
```

---

## 3. Repository Layout

```text
NetSentinelAI/
├── PROJECT_ARCHITECTURE.md          # System & ML architecture specification
├── FEATURE_SCHEMA.md                # Canonical flow feature & taxonomy contract
├── INTEGRATION_CONTRACT.md          # Team module boundaries & I/O contracts
├── README.md                        # Setup, installation & usage guide
├── pyproject.toml                   # Package metadata & pytest configuration
├── requirements.txt                 # Core Python dependencies
├── .gitignore
├── detection/                       # Central ML Detection Engine (Martin Patel)
│   ├── __init__.py
│   ├── schema.py                    # Canonical feature specs, enums, validation
│   ├── contracts.py                 # Typed I/O contracts & module Protocols
│   ├── model_manager.py             # 5-model lifecycle, calibration & bundle I/O
│   ├── decision_engine.py           # Transparent fusion, OOD & verdict logic
│   ├── local_baseline.py            # SQLite adaptive baseline & warm-up guard
│   ├── explainability.py            # SHAP TreeExplainer & human-readable drivers
│   └── detection_engine.py          # Unified inference & explanation orchestrator
├── scripts/
│   └── demo_synthetic_pipeline.py   # End-to-end synthetic demo (non-production)
└── tests/                           # Pytest unit & integration test suite
    ├── helpers/
    │   └── synthetic_data.py        # Reproducible synthetic flow generator
    ├── test_schema_and_contracts.py
    ├── test_model_manager.py
    ├── test_decision_engine.py
    ├── test_local_baseline.py
    ├── test_explainability.py
    └── test_detection_engine_integration.py
```

*Note on Team Module Directories:* Collector (`Vivek`), Preprocessing (`Divy`), Evaluation (`Ayush`), and Dashboard/Packaging (`Krish`) modules are owned independently by those team members and are intentionally **not** stubbed or duplicated inside this repository. Their exact expected interfaces are defined in `detection/contracts.py` and `INTEGRATION_CONTRACT.md`.

---

## 4. ML Detection Architecture Details

### 4.1 Five-Model Complementary Suite
| Model Slot | Algorithm | Task | Calibration / Normalization | Role in Decision |
|---|---|---|---|---|
| `rf_binary` | `RandomForestClassifier` | `NORMAL` vs `ATTACK` | `CalibratedClassifierCV` (sigmoid/isotonic) | Low-variance bagging detector |
| `xgb_binary` | `XGBClassifier` | `NORMAL` vs `ATTACK` | `CalibratedClassifierCV` (sigmoid/isotonic) | High-capacity boosted detector |
| `rf_multiclass` | `RandomForestClassifier` | 6-class taxonomy | `CalibratedClassifierCV` | Attack family attribution |
| `xgb_multiclass` | `XGBClassifier` | 6-class taxonomy | `CalibratedClassifierCV` | Attack family attribution |
| `isolation_forest` | `IsolationForest` | Unsupervised novelty | Benign-quantile score normalization `[0, 1]` | Flags unusual/OOD behaviour |

### 4.2 Decision Strategy & Five-State Taxonomy
Rather than a naive `mean(P_rf, P_xgb) > 0.5` rule, `DecisionEngine` evaluates each flow through transparent, auditable gates:

1. **Out-of-Distribution (OOD) & Epistemic Check:**
   - Computes robust standardized distance (`|x - median| / IQR_scale`) against training benign reference statistics (`OODReferenceStats`) and counts out-of-range features.
   - Evaluates Isolation Forest normalized novelty score and supervised inter-model disagreement (`|P_rf_bin - P_xgb_bin|`, multiclass Jensen-Shannon divergence).
   - If feature-space OOD score exceeds `ood_distance_threshold` AND supervised models lack high-agreement malicious consensus (or exhibit high multiclass entropy), verdict is `UNKNOWN_OOD`.

2. **Supervised Malicious Detection Gate:**
   - Computes performance-weighted calibrated binary probability:
     `P_bin = w_rf_bin * P_rf_bin + w_xgb_bin * P_xgb_bin` (where weights come from Ayush's validated `DecisionPolicy`).
   - Computes weighted calibrated multiclass distribution `P_multi` and derives `P_multi_attack = 1.0 - P_multi[NORMAL]`.
   - Checks binary-vs-multiclass consistency, inter-model agreement, and multiclass margin/entropy.
   - If `P_bin >= attack_threshold` AND `P_multi_attack >= multiclass_attack_threshold` AND models agree within `max_model_disagreement`, verdict is `MALICIOUS` with the top attack category (or `UNKNOWN_ATTACK` if category confidence is below `category_min_confidence`).

3. **Borderline / Disagreement Gate:**
   - If supervised attack evidence is elevated (`>= review_threshold`) or models strongly disagree on an in-distribution flow, verdict is `UNCERTAIN_REVIEW` rather than silently choosing `NORMAL` or emitting a false positive.

4. **Local Behavioural & Anomaly Gate (Non-Attack Novelty):**
   - Queries `LocalBaselineTracker` (SQLite) for environment/host drift z-scores.
   - If the local baseline has completed warm-up and detects significant behavioural drift, OR Isolation Forest flags statistical novelty **without** supervised malicious corroboration, verdict is `UNUSUAL_BEHAVIOUR`.

5. **Normal Baseline:**
   - Otherwise, verdict is `NORMAL` (`RecommendedAction.LOG_ONLY`).

---

## 5. Local Behavioural Adaptation & Safety Guarantees

- **Storage:** SQLite database (`local_baseline.db`) in WAL mode using standard `sqlite3`.
- **Warm-Up Guard:** Tracks `observed_flows` and `first_seen_utc`. Drift alerts are suppressed (`baseline_status="WARMING_UP"`) until `observed_flows >= min_warmup_flows` (default 200) and optional elapsed time is satisfied.
- **Anti-Poisoning Guard:** Only flows classified as `NORMAL` with low anomaly and low OOD scores update the rolling Welford mean/variance statistics, with per-feature robust clipping.
- **No Unverified Global Retraining:** `LocalBaselineTracker` has no reference to `ModelManager` estimators and never alters global classifier weights.

---

## 6. Explainability (SHAP) Architecture

- `ShapExplainer` attaches `shap.TreeExplainer` instances to the underlying tree estimators of the calibrated RF and XGBoost models.
- Produces structured `FeatureContribution` entries (feature name, human-readable label, observed value, SHAP impact value, direction `INCREASES_RISK` / `DECREASES_RISK`).
- Supports configurable execution (`all`, `flagged_only`, `on_demand`) to keep laptop CPU overhead low during benign traffic bursts.
- Every explanation includes a mandatory non-proof epistemic disclaimer.
