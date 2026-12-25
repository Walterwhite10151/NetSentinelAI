# NETSENTINEL AI 2.0 — Adaptive Cross-Platform Network Intrusion Detection System

**Project Lead & System Architect:** Martin Patel  
**Supported Platforms:** Windows, Linux, macOS (local execution)

NETSENTINEL AI 2.0 is a freshly built, open-source, passive Network Intrusion Detection System (NIDS) focused on cross-environment generalization, calibrated uncertainty handling, local behavioural adaptation without unverified global retraining, and SHAP-based explainability.

---

## Core Architecture & Documentation

- [PROJECT_ARCHITECTURE.md](PROJECT_ARCHITECTURE.md) — 5-layer architecture, ML design, and safety invariants
- [FEATURE_SCHEMA.md](FEATURE_SCHEMA.md) — Canonical 28-feature schema (`v2.0.0`) & 6-class attack taxonomy
- [INTEGRATION_CONTRACT.md](INTEGRATION_CONTRACT.md) — Team module boundaries & cross-team interfaces

### Central Detection Package (`detection/`)
- `detection/schema.py` — Canonical feature definitions, taxonomy enums, and matrix/DataFrame validation
- `detection/contracts.py` — Typed Pydantic contracts & runtime `Protocol` interfaces for Vivek, Krish, Ayush, and Divy
- `detection/model_manager.py` — Calibrated RF (binary & multiclass), calibrated XGBoost (binary & multiclass), Isolation Forest, OOD stats, and SHA-256 bundle persistence
- `detection/decision_engine.py` — Non-blind weighted fusion, inter-model agreement, OOD/uncertainty gating, 5-state verdict assignment (`NORMAL`, `MALICIOUS`, `UNUSUAL_BEHAVIOUR`, `UNKNOWN_OOD`, `UNCERTAIN_REVIEW`)
- `detection/local_baseline.py` — SQLite-backed local behavioural baseline with warm-up & anti-poisoning guards
- `detection/explainability.py` — SHAP `TreeExplainer` risk/mitigating drivers with non-proof disclaimer
- `detection/detection_engine.py` — Unified orchestrator (`DetectionEngine`)

### Integrated Upstream Packages (`agent/`, `data_pipeline/`)
- `agent/` (**Vivek** — Network Collector): `PlatformAdapter`, `ScapyCaptureBackend`, `WindowAggregator`, `FlowAggregator`, and `NetworkCollector` (`CollectorProtocol` -> `RawNetworkFlow`)
- `data_pipeline/` (**Krish** — Dataset Engineering, Feature Engineering & Preprocessing): `CSVIngestionEngine`, `LabelNormalizer`, `FeatureEngineer`, `FlowPreprocessor` (`PreprocessorProtocol` -> `ProcessedFlowBatch`), `DatasetSplitter`, `DataQualityMonitor`, `OODReferenceArtifact`, and `DataPipeline`

### Team Ownership Boundaries
- **Vivek:** Network Collector (`agent/`, `CollectorProtocol` -> `RawNetworkFlow`)
- **Krish:** Dataset Engineering, Feature Engineering & Preprocessing (`data_pipeline/`, `PreprocessorProtocol` -> `ProcessedFlowBatch`)
- **Martin Patel:** Software Architecture & Central Detection Engine (`detection/`)
- **Ayush:** Model Evaluation & Threshold Optimization (`EvaluatorProtocol` -> `DecisionPolicy`)
- **Divy:** Streamlit Dashboard & Packaging (`DashboardConsumerProtocol`)

---

## Setup Instructions (Windows, Linux, macOS)

### 1. Create a Virtual Environment

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run the Test Suite

```bash
pytest
```

### 3. Launch the SOC Dashboard (Streamlit)

```bash
streamlit run dashboard/app.py
```

The dashboard starts in **DEMO MODE** (using deterministic M1 fixtures from `detection/dashboard_fixtures.py`) and supports switching explicitly to **LIVE MODE** (`NetSentinelPipeline`). If no live pipeline or model bundle is available, LIVE MODE displays an explicit status/error message rather than silently substituting demo data.

### 4. Run the Synthetic Integration Demos

```bash
python scripts/demo_synthetic_pipeline.py
python scripts/demo_preprocessing_pipeline.py
```

### 5. End-to-End Integration Pattern (Live / Batch)

```python
from agent import CollectorConfig, NetworkCollector
from data_pipeline import FlowPreprocessor, PreprocessingConfig
from detection import DetectionEngine

preprocessor = FlowPreprocessor(PreprocessingConfig(scaling_strategy="none"))
raw_flows = collector.collect_batch(max_flows=100, timeout_sec=5.0)
batch = preprocessor.transform(raw_flows)
if batch.records:  # guard required because analyze_batch() expects >= 1 flow
    report = detection_engine.analyze_batch(batch)
```

---

## Key Design & Safety Guarantees
- **No Automatic Blocking:** All verdicts emit passive advisory actions (`LOG_ONLY`, `MONITOR`, `ANALYST_REVIEW`, `HIGH_PRIORITY_ALERT`).
- **Isolation Forest != Attack:** Unsupervised anomalies without supervised corroboration produce `UNUSUAL_BEHAVIOUR` or `UNKNOWN_OOD`, never confirmed `MALICIOUS`.
- **No Blind Probability Averaging:** Model fusion weights and thresholds are explicitly parameterized via `DecisionPolicy` and logged in `DecisionBreakdown`.
- **No Unverified Global Retraining:** `LocalBaselineTracker` stores local drift statistics in SQLite (`WAL` mode) with a mandatory warm-up period and normal-only updates, leaving global classifiers immutable.
- **SHAP Epistemic Disclaimer:** Every explanation explicitly states that feature attributions explain model behaviour and do not constitute proof of an attack.
