# NetSentinel AI 2.0 — M15 Warmed-Baseline Model Comparison (`Candidate 003` vs `Candidate 005` + `Candidate 004` Control)

**Live Capture Basis:** Single passive `Wi-Fi` capture (`360.54s`, `42,050` packets, `0` drops, **`883` emitted flows** across `489` batches)  
**Stream Integrity Hash:** `flow_stream_sha256 = 0c5217744282f6ee678dbe8bc8edc36862639c629517723e81f02c2ef4555f37` (byte-identical chronological replay into isolated pipelines with fresh SQLite databases and `min_warmup_flows=200`)  
**Labeling Methodological Guard:** Unlabelled live LAN traffic — **zero ground-truth precision/recall/FPR claims are made**; alerts are analyzed strictly as operational false-alarm burden on ordinary ambient Wi-Fi traffic.

---

## 1. Bundle Provenance & Active Decision Policies

| Model Profile | Bundle Version | Binary RF / XGB Calibration | Policy `attack_threshold` / `multiclass_attack_threshold` / `review_threshold` | Warmup Transition (`Wi-Fi` `READY`) |
| :--- | :--- | :--- | :---: | :--- |
| **`candidate_003_cse2018_l3`** | `2.0.0-cse2018-l3-003` | Isotonic / Sigmoid (calibrated) | `0.30` / `0.36` / `0.15` | Flow **`#284`** (`403` total safe obs) |
| **`candidate_005_cse2018_l3_cal`** | `2.0.0-cse2018-l3-cal-005` | Isotonic / Isotonic (calibrated) | `0.35` / `0.39` / `0.15` | Flow **`#351`** (`352` total safe obs) |
| **`candidate_004_cse2018_l3_dos`** *(Control Default)* | `2.0.0-cse2018-l3-dos-004` | **Uncalibrated RF fallback** / Isotonic | `0.22` / `0.26` / `0.15` | Flow **`#351`** (`352` total safe obs) |

All three bundles share canonical schema version `2.0.0`, canonical schema hash, and `l3_ip_total` feature parity (`28` canonical features). Across all three runs, peer scope `mac:a8:93:4a:0d:1a:9b` stayed `WARMING_UP` (`7–14` safe flows).

---

## 2. Overall & Baseline-Phase Comparison (`883` Identical Live Flows)

### A. Overall Stream (`883` Flows)

| Metric | `Candidate 003` | `Candidate 005` | `Candidate 004` *(Control)* |
| :--- | :---: | :---: | :---: |
| `NORMAL` | `439` (`49.72%`) | `388` (`43.94%`) | `388` (`43.94%`) |
| **`MALICIOUS`** | **`8` (`0.906%`)** | **`12` (`1.359%`)** | **`57` (`6.455%`)** |
| **`UNCERTAIN_REVIEW`** | **`92` (`10.42%`)** | **`298` (`33.75%`)** | `262` (`29.67%`) |
| `UNUSUAL_BEHAVIOUR` | `256` (`28.99%`) | `147` (`16.65%`) | `153` (`17.33%`) |
| `UNKNOWN_OOD` | `88` (`9.97%`) | `38` (`4.30%`) | `23` (`2.60%`) |
| Deduplicated SQLite Incidents | `137` | `152` | `159` |
| Replay Wall Time (`883` flows) | `51.101s` | `42.266s` | `41.997s` |

### B. Pre-Warmup (`WARMING_UP`) vs. Post-Warmup (`READY`) Separation

| Phase & Model | Flow Count | `MALICIOUS` (Rate) | `UNCERTAIN_REVIEW` (Rate) | `UNUSUAL_BEHAVIOUR` (Rate) | `UNKNOWN_OOD` (Rate) | `NORMAL` (Rate) | Drift Flags |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`003` `WARMING_UP`** | `317` | `2` (`0.631%`) | `39` (`12.30%`) | `36` (`11.36%`) *(IF-only)* | `13` (`4.10%`) | `227` (`71.61%`) | `0` |
| **`003` `READY`** | `566` | **`6` (`1.060%`)** | **`53` (`9.36%`)** | `220` (`38.87%`) | `75` (`13.25%`) | `212` (`37.46%`) | `363` |
| **`005` `WARMING_UP`** | `383` | `2` (`0.522%`) | `127` (`33.16%`) | `0` (`0.00%`) | `18` (`4.70%`) | `236` (`61.62%`) | `0` |
| **`005` `READY`** | `500` | **`10` (`2.000%`)** | **`171` (`34.20%`)** | `147` (`29.40%`) | `20` (`4.00%`) | `152` (`30.40%`) | `328` |
| **`004` `WARMING_UP`** | `383` | `23` (`6.005%`) | `113` (`29.50%`) | `0` (`0.00%`) | `11` (`2.87%`) | `236` (`61.62%`) | `0` |
| **`004` `READY`** | `500` | **`34` (`6.800%`)** | `149` (`29.80%`) | `153` (`30.60%`) | `12` (`2.40%`) | `152` (`30.40%`) | `328` |

---

## 3. Detection Origin Breakdown & Disagreement Analysis

### Detection Origin (Overall `883` Identical Flows)
- **`Candidate 003`:** `MALICIOUS|direct_ml: 8` (`0` session-inherited); `UNCERTAIN_REVIEW`: `78` `direct_ml`, `8` `session_context_inherited`, `6` `uncertain_missing_context`.
- **`Candidate 005`:** `MALICIOUS`: `11` `direct_ml`, `1` `session_context_inherited` (inherited on exact 5-tuple TCP teardown of a flagged parent); `UNCERTAIN_REVIEW`: `246` `direct_ml`, `46` `session_context_inherited`, `6` `uncertain_missing_context`.
- **`Candidate 004`:** `MALICIOUS|direct_ml: 57`; `UNCERTAIN_REVIEW`: `209` `direct_ml`, `47` `session_context_inherited`, `6` `uncertain_missing_context`.

### Critical Operational Insights
1. **Why M15 Warmed Validation Changed the Picture vs. M14 (`223`-Flow Run):**  
   In M14's smaller pre-warmup capture (`223` flows), `candidate_005` emitted only `1` (`0.45%`) `MALICIOUS` alert. Across the richer `883`-flow run spanning real TLS/HTTPS burst traffic into `READY` baseline state, `candidate_005` increased to **`12` (`1.359%`) `MALICIOUS`** (`10` in the second half) and **`298` (`33.75%`) `UNCERTAIN_REVIEW`**, breaching the `< 1.0%` hard `MALICIOUS` burden threshold and the `<= 25%` review advisory threshold.
2. **Baseline Drift vs. Review/Unusual Trade-Off:**  
   In `cross_tab_both_ready` (`Wi-Fi` `READY` for both `003` and `005`): `47` flows that `003` routed cleanly to non-attack `UNUSUAL_BEHAVIOUR` and `46` `UNKNOWN_OOD` flows shifted into `005`'s `UNCERTAIN_REVIEW` queue (`multi_prob >= 0.15`), while `6` `003` `UNCERTAIN_REVIEW` + `2` `UNKNOWN_OOD` flows shifted into `005`'s `MALICIOUS` bucket (and only `2` flows were `MALICIOUS` on both).
3. **`Candidate 003` vs `Candidate 005` Pilot Trade-Off Remains Real:**  
   **`Candidate 003`** achieved the lowest overall live alert burden (`0.906%` `MALICIOUS`, `10.42%` `UNCERTAIN_REVIEW`), making it the strongest live-precision profile, even though M8/M9 offline evaluations established weaker offline `DoS`/`Slowloris` recall than `005`. **`Candidate 004`** remains unsuitable as a low-noise default (`6.455%` `MALICIOUS`).
