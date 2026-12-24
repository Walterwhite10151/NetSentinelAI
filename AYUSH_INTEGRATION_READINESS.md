# NETSENTINEL AI 2.0 — Integration Readiness Audit (Member 4: Ayush)

**Auditor:** Ayush (ML Training, Evaluation, Calibration & Validation)  
**Date:** 2026-12-23  
**Git Branch:** `feature/ayush-model-training`  
**Audit Verdict:** **`READY FOR INTEGRATION WITH DOCUMENTED LIMITATIONS`**

---

## 1. Compatibility with `detection/model_manager.py` & Canonical Schema

Read-only verification against `detection/` (`ModelManager`, `DetectionEngine`, `ShapExplainer`, `LocalBaselineTracker`) and `data_pipeline/` (`FlowPreprocessor`) passed:

- **Schema & Hash Parity:** All 3 bundles (`candidate_001`, `candidate_002`, `candidate_003`) match `SCHEMA_VERSION = "2.0.0"`, `CANONICAL_SCHEMA_HASH = 6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`, `CANONICAL_FEATURE_NAMES` (28 features), and `CANONICAL_CLASSES` (6 classes).
- **Bundle Integrity (`ModelManager.load_bundle(..., verify_checksums=True)`):**
  - `models/v2/candidate_001` (`2.0.0-cic2017-baseline-001`, `attack_threshold = 0.15`) — **PASSED**
  - `models/v2/candidate_002` (`2.0.0-cic2017-opt-002`, `attack_threshold = 0.66`) — **PASSED**
  - `models/v2/candidate_003` (`2.0.0-cic2017-opt-003`, `attack_threshold = 0.41`) — **PASSED** *(recommended)*
- **Preprocessor Parity (`FlowPreprocessor.load("prepared/cic2017_v1/preprocessor_bundle.json", verify_checksum=True)`):** **PASSED** (`scaling_strategy = "none"`, `is_fitted = True`, `fit_row_count = 1,523,784`).
- **End-to-End `DetectionEngine` + `ShapExplainer` + `LocalBaselineTracker` Smoke Check (`candidate_003`, 10 test flows):** **PASSED** (`bundle_version = "2.0.0-cic2017-opt-003"`, `5 MALICIOUS` + `5 UNKNOWN_OOD`, `10/10` flagged flows produced valid `ShapExplanation` payloads).

---

## 2. Integration Instructions & Bundle Path Suitability

### Bundle Path Assessment
- **Current paths (`models/v2/candidate_001`, `candidate_002`, `candidate_003`):**
  - Properly versioned and isolated (`allow_overwrite=False` protected `candidate_001`).
  - **`.gitignore` rule:** `models/*/` and `models/*.joblib` / `models/*.json` are git-ignored by design so large binaries (`~21.8–43.7 MB` per bundle) are not committed to Git. Martin and Divy must copy/distribute `models/v2/candidate_003/` (or promote it to `models/v2/production/` / `models/active/`) out-of-band or via release packaging.
- **Loading snippet verified in `AYUSH_FINAL_ML_HANDOVER.md`:**
  - `ModelManager.load_bundle("models/v2/candidate_003", verify_checksums=True)` loads directly without custom loaders or path hacks.

---

## 3. Gaps, Missing Dependencies & Configuration Notes

| Item | Current State | Impact / Action Required |
|---|---|---|
| **`scapy>=2.5.0`** | Declared in `requirements.txt` & `pyproject.toml`, **NOT installed in `.venv`** | Live packet capture (`ScapyCaptureBackend`) and PCAP replay (`extract_raw_flows_from_pcap()`) cannot run in `.venv` until `pip install scapy>=2.5.0` (+ OS Npcap/libpcap/ChmodBPF). |
| **`streamlit>=1.36.0`** | Declared in `requirements.txt` & `pyproject.toml`, **NOT installed in `.venv`** | Required for Divy's Layer 5 dashboard environment (`pip install -r requirements.txt`). |
| **`pyproject.toml` package discovery** | `include = ["detection*", "agent*", "data_pipeline*"]` | `training*` is not yet listed in `[tool.setuptools.packages.find]`; optional if Martin wants `training` included in editable/wheel installs (`pytest` works via `pythonpath = ["."]`). |
| **Git-ignored ML artifacts** | `models/v2/candidate_003/` & `prepared/cic2017_v1/preprocessor_bundle.json` are local-only | Must be packaged/copied into the runtime bundle directory for deployment; not tracked in Git. |
| **Model & Data Limitations (Unresolved)** | Open & documented | (1) `BOTNET` intra-day temporal drift (`0.0000` test F1), (2) CSE-CIC-IDS2018 covariate shift & Feature 28 `UNSUPPORTED` (`PSI = 11.54`), (3) `l4_payload_only` CSV vs. `l3_ip_total` live capture skew (`NOT VERIFIED`). |
| **Dashboard Queue Separation** | `candidate_003` routes `13.87%` of 2017 benign flows to `UNCERTAIN_REVIEW`/`UNKNOWN_OOD` | Divy's UI should separate `HIGH_PRIORITY_ALERT` (`MALICIOUS`) from `ANALYST_REVIEW` (`UNCERTAIN_REVIEW`/`UNKNOWN_OOD`) and `MONITOR` (`UNUSUAL_BEHAVIOUR`). |

---

## 4. Concise Integration Checklist for Martin

1. **Review & Merge PR:** Review `feature/ayush-model-training` (note `data_pipeline/ingestion.py` has the surgical streaming `_detect_encoding()` fix for mid-file `cp1252` bytes; `detection/` and `agent/` are untouched).
2. **Verify Test Suite:** Run `.venv/bin/python -m pytest -v --tb=short` (confirmed `85 passed`).
3. **Select Active Bundle:** Point `ModelManager.load_bundle(...)` to `models/v2/candidate_003` (`verify_checksums=True`), or copy `models/v2/candidate_003/` to your configured active bundle path.
4. **Install Runtime Extras:** Install `scapy>=2.5.0` and `streamlit>=1.36.0` in the target runtime environment (`pip install -r requirements.txt`).
5. **Verify Live/PCAP Parity (Next Milestone):** Run `extract_raw_flows_from_pcap()` on a local `.pcap` sample once `scapy` is installed, and verify `l3_ip_total` byte alignment before declaring live-wire calibration complete.
6. **Optional `pyproject.toml` Update:** Add `"training*"` to `[tool.setuptools.packages.find].include` if `training` should be packaged in wheel/editable installs.
