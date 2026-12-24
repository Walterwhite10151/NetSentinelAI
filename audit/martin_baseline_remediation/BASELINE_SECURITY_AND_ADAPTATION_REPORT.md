# Baseline Security, Adaptation, Categorical Novelty & Warm-Up Report (`AUD-05`, `AUD-08`)

**Modified Modules:** `detection/local_baseline.py`, `detection/contracts.py`, `detection/detection_engine.py`

---

## 1. Categorical Protocol, Destination Port & Destination IP Novelty (`AUD-05`)

- Added bounded SQLite table `device_categorical_stats(host_scope, category_kind, category_value, count, last_seen_utc)` capped at `max_categories_per_kind = 128` per device/kind.
- Tracks discrete frequencies exclusively on verified safe `NORMAL` flows via `update_batch_if_safe(..., metadata=meta)` (and forwarded by `DetectionEngine.analyze_batch()`):
  - **`protocol`:** Flags `unseen_protocol:<PROTO>` when unseen (or frequency `< 0.01`) after warm-up (`observed >= min_warmup_flows`).
  - **`dst_port`:** Flags `unseen_dst_port:<PORT>` when an unseen destination port appears on a port-stable device (`distinct_ports <= 25` or `top_port_share >= 0.70`), directly resolving the UDP/53 -> TCP/22 and bucket 0 -> bucket 1 numeric blind spots.
  - **`dst_ip`:** Flags `unseen_dst_ip:<IP>` only for focused-destination devices (`distinct_ips <= 20`, e.g., IoT devices), avoiding false positives on high-cardinality web-browsing workstations.
- Numeric (`drifted_features`) and categorical (`categorical_anomalies`) evidence remain explicitly separated on `BaselineAssessment`, and neither flags confirmed `MALICIOUS` without supervised consensus.

## 2. Robust Warm-Up Initialization (`AUD-08`)

- Added bounded `device_warmup_samples` buffer retaining safe `NORMAL` flow vectors until `observed_flows == min_warmup_flows`.
- At warm-up graduation, `_compute_robust_stats_from_samples()` computes per-feature **median + MAD/IQR robust spread** (`8.0 * max(1.4826 * mad, 0.7413 * iqr, 0.25 * |med|, _feature_min_scale)`), trimming extreme startup spikes (flow #1 or final warm-up flow) while retaining normal heavy-tailed variance, then clears the temporary warm-up buffer cleanly.
- Anti-poisoning exclusion remains enforced (`Verdict.NORMAL`, `iso_score < 0.65`, `ood_distance < 4.0`).

---

## 3. Verification & Boundaries

- **Implemented:** Yes.
- **Tested synthetically:** Yes (`test_aud05_categorical_protocol_port_and_ip_novelty`, `test_aud08_robust_warmup_rejects_first_and_last_outlier_spikes`, `test_device_baseline.py`, `test_local_baseline.py`).
- **Verified against real datasets / live captures:** **Still pending** (longitudinal software-update drift & false-positive tuning require live LAN telemetry).
