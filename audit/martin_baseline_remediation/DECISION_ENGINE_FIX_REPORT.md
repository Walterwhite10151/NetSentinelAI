# Decision Engine Baseline Evidence Fix Report (`AUD-14`, `AUD-15`)

**Modified Module:** `detection/decision_engine.py`  
**Regression Tests:** `tests/test_audit_remediation_regression.py::test_aud14_aud15_decision_engine_patterns_and_simultaneous_gate3_drift`, `tests/test_decision_engine.py`

---

## 1. Fixes Implemented

1. **Cross-Gate Local Baseline Drift Attribution (`AUD-15`):**
   - Added `_append_local_drift_evidence()` and invoked it whenever `is_local_drift` holds across **all** decision gates (Gate 1 Extreme/Moderate OOD, Gate 2 Supervised Malicious Consensus, Gate 3 Uncertain/Disagreement, and Gate 4 Unusual Behaviour).
   - Gate 3 (`UNCERTAIN_OR_DISAGREEMENT_GATE`) now preserves `"LOCAL_BASELINE_DRIFT"` in `triggered_gates` and includes `identity_source`, `anomaly_pattern`, `recent_anomaly_count`, `drifted_features`, and `categorical_anomalies` in `DecisionBreakdown.reasons`.
2. **Pattern-Aware Severity & Action Differentiation (`AUD-14`):**
   - Within Gate 4 (`Verdict.UNUSUAL_BEHAVIOUR`, `attack_category=None` — **never** `MALICIOUS`):
     - `one_off` deviation → `Severity.LOW`, `RecommendedAction.MONITOR`.
     - `repeated` (`recent_anomaly_count >= repeated_anomaly_threshold`) or `sudden_shift` or dual `is_iso_anomaly + is_local_drift` → escalates to `Severity.MEDIUM`, `RecommendedAction.ANALYST_REVIEW` while explicitly remaining `UNUSUAL_BEHAVIOUR` rather than `MALICIOUS`.
   - Categorical-only anomalies (`max_drift_z_score == 0.0`, `categorical_anomalies` non-empty) compute calibrated non-zero unusual confidence cleanly.
3. **Preserved Safeguards:**
   - Strong supervised attack consensus still resolves `Verdict.MALICIOUS` even when a device baseline is `NORMAL`.
   - Inter-model disagreement still routes to `Verdict.UNCERTAIN_REVIEW`.

---

## 2. Verification & Boundaries

- **Implemented & Tested Synthetically:** Yes (`test_aud14_aud15_decision_engine_patterns_and_simultaneous_gate3_drift` + all 7 tests in `tests/test_decision_engine.py`).
- **Real Datasets / Live Captures:** **Still pending**.
