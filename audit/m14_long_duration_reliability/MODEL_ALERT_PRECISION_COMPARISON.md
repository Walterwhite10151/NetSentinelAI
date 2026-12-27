# NetSentinel AI 2.0 — Candidate 003 vs. Candidate 005 Controlled Live Precision Comparison (M14)

**Experimental Design (Zero Exposure Bias):**  
Genuine live Windows `Wi-Fi` traffic was captured passively once via `NetworkCollector(interface="Wi-Fi")` over `180.44s` (`5,040` packets, `0` drops, `223` emitted `RawNetworkFlow` records across `117` arrival batches). That **exact identical ordered `RawNetworkFlow` stream** (same L2 MACs, L3 byte counts, TCP flags, window port counts, and timestamps) was replayed identically through isolated fresh `NetSentinelPipeline` + `LocalBaselineTracker` instances loaded with:
1. **`candidate_003_cse2018_l3`** (`2.0.0-cse2018-l3-003`)
2. **`candidate_005_cse2018_l3_cal`** (`2.0.0-cse2018-l3-cal-005`)
3. **`candidate_004_cse2018_l3_dos`** (`2.0.0-cse2018-l3-dos-004`, current default control reference)

Because baseline warmup requires `200` confirmed `NORMAL` flows per scope and this controlled live stream contains `197` flows on `Wi-Fi` and `26` flows on `mac:a8:93:4a:0d:1a:9b`, **neither scope completed warmup (`LOCAL_BASELINE_DRIFT` = 0 across all 3 runs)** — cleanly isolating pure **supervised + OOD/IF + session-context behavior** under cold-start conditions.

---

## 1. Controlled Verdict & False-Alarm Comparison (`n = 223` identical live `Wi-Fi` flows)

| Metric | `candidate_003` | `candidate_005` | `candidate_004` *(Default Control)* |
| :--- | ---: | ---: | ---: |
| **Bundle Policy (`attack / multi / review`)** | `0.30 / 0.36 / 0.15` | `0.35 / 0.39 / 0.15` | `0.22 / 0.26 / 0.15` |
| **Calibration Status (4 Supervised Slots)** | `4/4` calibrated (`xgb_bin`: sigmoid) | `4/4` calibrated (`rf_bin`: prefit isotonic) | `3/4` calibrated (`rf_bin`: uncalibrated) |
| **`NORMAL` Flows** | **`172` (`77.13%`)** | `157` (`70.40%`) | `158` (`70.85%`) |
| **`MALICIOUS` Alerts (Live Benign FPR)** | **`0` (`0.00%`)** | **`1` (`0.45%`)** | `7` (`3.14%`) |
| **`UNCERTAIN_REVIEW` Alerts (`review_rate`)** | **`29` (`13.00%`)** | **`54` (`24.22%`)** | `50` (`22.42%`) |
| **`UNKNOWN_OOD` Alerts** | `9` (`4.04%`) | `9` (`4.04%`) | `6` (`2.69%`) |
| **`UNUSUAL_BEHAVIOUR` Alerts** | `13` (`5.83%`) | `2` (`0.90%`) | `2` (`0.90%`) |
| **Deduplicated Incidents Stored** | **`32`** | `42` | `42` |
| **Mean Batch Latency / P95 (`ms`)** | `230.600 / 265.435` | **`182.922 / 206.109`** | `181.875 / 206.003` |

---

## 2. Detection Origin, Confidence, Device Scope & Session/Baseline Attribution

| Breakdown Dimension | `candidate_003` | `candidate_005` | `candidate_004` *(Control)* |
| :--- | :--- | :--- | :--- |
| **`MALICIOUS \| direct_ml`** | `0` | `1` (`TCP:65204`, `Wi-Fi`, `conf=0.8372`, `bin=0.8496`, `multi=0.4647`) | `6` (`TCP:443`, `80`, `65204`, `UDP:5353`) |
| **`MALICIOUS \| session_context_inherited`** | `0` | `0` | `1` |
| **`UNCERTAIN_REVIEW \| direct_ml`** | `22` | `42` | `38` |
| **`UNCERTAIN_REVIEW \| session_context_inherited`** | `3` | `8` | `8` |
| **`UNCERTAIN_REVIEW \| uncertain_missing_context`** | `4` | `4` | `4` |
| **`UNKNOWN_OOD \| direct_ml / inherited`** | `7` / `2` | `7` / `2` | `5` / `1` |
| **`UNUSUAL_BEHAVIOUR \| direct_ml`** | `13` | `2` | `2` |
| **Session-Inherited Non-Normal Alerts** | `5` | `10` | `10` |
| **Missing-Context Uncertain Alerts** | `4` | `4` | `4` |
| **Mean Confidence (`NORMAL` / `REVIEW` / `OOD`)** | `0.9209` / `0.3041` / `0.6442` | `0.9148` / `0.2879` / `0.6037` | `0.9109` / `0.3378` / `0.6448` |
| **Mean Binary Prob on `UNCERTAIN_REVIEW`** | `0.2215` | `0.2360` | `0.1695` |
| **Mean Multiclass Prob on `UNCERTAIN_REVIEW`** | `0.1941` | **`0.3461`** | `0.3518` |
| **Device Scopes (`Wi-Fi` / `mac:a8:93:4a:0d:1a:9b`)** | `197` / `26` | `197` / `26` | `197` / `26` |

---

## 3. Flow-by-Flow Disagreement Analysis (`003 -> 005` Cross-Tabulation)

Comparing exact verdict assignments across the identical `223` live flows:
- **`NORMAL -> NORMAL`: `154`**, **`UNCERTAIN_REVIEW -> UNCERTAIN_REVIEW`: `25`**, **`UNKNOWN_OOD -> UNKNOWN_OOD`: `6`**, **`UNUSUAL_BEHAVIOUR -> UNUSUAL_BEHAVIOUR`: `2`**.
- **Why `005` Generated `+25` More `UNCERTAIN_REVIEW` (`18` `NORMAL -> REVIEW`, `8` `UNUSUAL_BEHAVIOUR -> REVIEW`):**  
  Inspecting sample disagreements (`sample_disagreements_003_vs_005`) isolates the exact cause: on routine Google/Cloudflare IPv6 HTTPS flows (`TCP:443`) and short teardown continuations where **`rf_binary = 0.000`** (`weighted_bin ~ 0.00–0.07`), **`candidate_003` kept `multiclass_attack_prob = 0.0488–0.0848` (`< 0.15`), yielding `NORMAL` (`conf=0.86–0.93`)**. In contrast, **`candidate_005` (which retains M8's DoS-retrained Slowloris/GoldenEye multiclass estimators) scored `multiclass_attack_prob = 0.1703–0.4048 >= 0.15` (`review_threshold`)**, forcing Gate 3 (`UNCERTAIN_OR_DISAGREEMENT_GATE`) to flag benign HTTPS flows as `UNCERTAIN_REVIEW`.
- **Why `003` Flagged More `UNUSUAL_BEHAVIOUR` (`13` vs `2`):**  
  On background multicast/discovery traffic (`UDP:1900` SSDP `239.255.255.250`), `candidate_003`'s earlier `v1` Isolation Forest scored `0.683` (`ood=12.918`), triggering `ISOLATION_FOREST_UNUSUAL_ONLY`, whereas `candidate_005` (`v2` IF) scored `0.406` (`NORMAL`) on the same packet vector.
- **False-Positive `MALICIOUS` Summary:**  
  Relative to current default **`candidate_004`** (`7 / 223` = `3.14%` false `MALICIOUS` alerts across `TCP:443`, `TCP:80`, `TCP:65204`, and `UDP:5353`), **`candidate_005` reduced false `MALICIOUS` alerts by `85.7%` (`1 / 223` = `0.45%`)** while **`candidate_003` produced zero false `MALICIOUS` alerts (`0 / 223` = `0.00%`)** and **`46.3%` fewer analyst-review rows than `005` (`29` vs `54`)**.
- **Calibration Note:** While `candidate_003` exhibits superior normal live precision on this passive stream, M9/M10 offline evaluations showed `candidate_003` has poor recall on DoS Slowloris (`13.5%` operational recall) compared to `candidate_005` (`59.0%`/`47.8%`), preserving a genuine **DoS sensitivity vs. live TLS review-noise** deployment trade-off.
