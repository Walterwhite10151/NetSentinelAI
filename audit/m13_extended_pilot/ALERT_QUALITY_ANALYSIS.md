# NetSentinel AI 2.0 — M13 Live Alert Quality & Incident Forensic Analysis

**Scope:** Real passive Windows `Wi-Fi` captures analyzed without alert suppression or arbitrary downgrading:
1. **M12 Persisted Live Browser DB (`m12_pilot_incidents.db`):** `121` total deduplicated incidents (`81` `UNCERTAIN_REVIEW`, `13` `MALICIOUS`, `17` `UNUSUAL_BEHAVIOUR`, `10` `UNKNOWN_OOD`). *(Note: M12's separate `180.35s` scripted run reported `2` `MALICIOUS` and `22` `UNCERTAIN_REVIEW` at 180s inside an ephemeral temp DB cleaned up on exit; persisted individual incident forensics come from the preserved `m12_pilot_incidents.db` plus M13's newly persisted `300.01s` DB).*
2. **M13 `300.01s` Live `Wi-Fi` DB (`extended_incidents.db`):** `48` total deduplicated incidents (`36` `UNCERTAIN_REVIEW`, `5` `MALICIOUS`, `7` `UNKNOWN_OOD`).

---

## 1. M12 Live `Wi-Fi` `UNCERTAIN_REVIEW` Forensic Breakdown (`n = 81`, `107` occurrences)

| Cluster | Count (`occ`) | Origin & Context | Scope / Identity | Model Scores (`bin`: rf/xgb, `multi`, `IF`, `OOD`) | Top SHAP Drivers | Baseline Evidence | Explainability & Root Cause |
| :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- |
| **A. Midstream HTTPS (`TCP:443`) to Google/GitHub IPv4 & IPv6 CDNs** | `16` (`18`) | `direct_ml` (`none`) | `Wi-Fi` (`unverified_midstream_fallback`) | `bin=0.122` (`0.085`/`0.158`), `multi=0.308`, `IF=0.291`, `OOD=3.97` | `total_bwd_bytes`, `packet_len_min`, `psh_flag_ratio`, `total_bwd_packets` | `10` warming (`26–169`), `6` ready (`z=67.0` avg; `LOCAL_BASELINE_DRIFT` on `6`) | **Explainable normal TLS/HTTP2 traffic.** `candidate_004` `review_threshold=0.15` triggers on `multiclass_attack >= 0.15` (`0.308`), even though binary prob (`0.122`) is low (`< 0.22`). |
| **B. Link-Local IPv6 Gateway Multi-Port Discovery Probes (`fe80::7430:... -> fe80::9c86:...`)** | **`18`** (`18`) | `direct_ml` (`none`) | `mac:a8:93:4a:0d:1a:9b` (`verified_syn`) | `bin=0.050–0.065` (`rf~0.107`, `xgb=0.000`), `multi=0.314–0.452`, `IF~0.19`, `OOD=1.50` | **`rst_flag_ratio`**, **`syn_flag_ratio`**, `src_unique_dst_ports_window`, `total_bwd_bytes` | Warming (`0/200`) | **Genuine multi-port probe pattern (NOT benign noise to hide).** Touched 15+ local ports (`7547, 7676, 7680, 7777, 8001–8443`) with SYN->RST responses, matching OS/UPnP/gateway discovery or port-sweep behavior. Flagging `UNCERTAIN_REVIEW` is desirable analyst visibility. |
| **C. IPv6/TLS SYN-Initiated Google HTTPS (`TCP:443`)** | `9` (`9`) | `direct_ml` (`none`) | `mac:a8:93:4a:0d:1a:9b` (`verified_syn`) | `bin=0.124` (`0.113`/`0.134`), `multi=0.353`, `IF=0.402`, `OOD=2.83` | `fwd_packet_len_mean`, `total_fwd_bytes`, `packet_len_min` | Warming (`0–4/200`) | **Explainable normal HTTPS CDN traffic.** Modern bursty packet length distribution shifts `multiclass_attack` (`0.353`) above `0.15` review threshold. |
| **D. TCP Teardown Continuations (`TCP:443`)** | `14` (`32`) | `session_context_inherited` (`inherited_session`) | `Wi-Fi` (`unverified_midstream_fallback`) | `bin=0.237` (`0.128`/`0.345`), `multi=0.362`, `IF=0.179`, `OOD=1.53` | `flow_duration_ms`, `flow_iat_mean_ms`, `packet_len_min`, `rst_flag_ratio` | `10` warming / `4` ready | **Session inheritance prevented false escalation.** Short `FIN`/`RST` tails (`delta ~0.304 ms`) matched closed `UNCERTAIN_REVIEW` parent sessions on exact 5-tuple; `6` of these had raw `bin >= 0.22` (`SUPERVISED_MALICIOUS_CONSENSUS`) and were safely retained as `UNCERTAIN_REVIEW` from parent context. |
| **E. Unpaired Expired/Midstream 1–2 Pkt TCP Fragments (`443` / `80`)** | `5` (`5`) | `uncertain_missing_context` (`expired=4`, `missing=1`) | `Wi-Fi` (`unverified_midstream_fallback`) | `bin=0.421` (**`rf=0.234` vs `xgb=0.609`**, `dis=0.375`), `multi=0.420`, `OOD=2.71` | `rst_flag_ratio`, `flow_duration_ms`, `flow_iat_mean_ms` | `2` ready / `3` warming | **Inter-model disagreement & missing-context protection working as designed.** Uncalibrated XGBoost spiked to `0.609` on bare FIN/RST fragments while RF stayed `0.234`; `dis=0.375 > 0.35` + missing context safely held verdict at `UNCERTAIN_REVIEW` (`conf=0.050`). |
| **F. Local mDNS / DNS (`UDP:5353`, `53`) & Ephemeral Server-to-Client Midstream Ports (`5222`, `52k–65k`)** | `19` (`25`) | `direct_ml` (`none`) | `Wi-Fi` (`18`) & `mac` (`1`) | `bin=0.017–0.362`, `multi=0.204–0.406`, `IF=0.209–0.672`, `OOD=0.56–7.29` | `total_bwd_bytes`, `fwd_packet_len_std`, `bwd_packet_len_mean` | Mix of warming & `5` ready (`z=10.8–629.3`) | **Explainable LAN multicast (`224.0.0.251`/`ff02::fb`), DNS (`10.161.57.206`), XMPP/Meta (`5222`), and midstream cloud push.** Fallback aggregation on `Wi-Fi` exaggerates `z`-scores when small UDP flows follow heavy HTTPS bursts. |

---

## 2. Corroboration in M13 Fresh `300.01s` Live `Wi-Fi` Capture (`n = 36` `UNCERTAIN_REVIEW`, `57` occ)

M13's independent `5-minute` capture reproduced the exact same failure/uncertainty taxonomy under live traffic (`24,122` packets):
- `11` (`11` occ) `direct_ml` on `mac:a8:93:4a:0d:1a:9b` (`TCP:443`, `bin=0.099`, `multi=0.361`): normal Google/Akamai HTTPS triggers `multi >= 0.15`.
- `12` (`26` occ) `session_context_inherited` (`TCP:443` `n=11`, `TCP:80` `n=1`): **11** short FIN/RST tails had raw `bin=0.280–0.305 >= 0.22` and were safely held to parent `UNCERTAIN_REVIEW` rather than promoted to false `MALICIOUS`.
- `2` (`2` occ) `uncertain_missing_context` (`TCP:443` expired Cloudflare fragments): RF `0.234` vs XGB `0.609` disagreement held at `conf=0.050`.
- `11` (`18` occ) `direct_ml` (`Wi-Fi` `TCP:443`, `UDP:53`, `UDP:5353`, `TCP:5228`, reverse ephemeral ports): explainable HTTPS/DNS/mDNS/Google FCM traffic.
- **`5` (`9` occ) Live `MALICIOUS` (`UNKNOWN_ATTACK`) False Alarms under `candidate_004`:** All 5 were normal Google/Cloudflare HTTPS (`443`, `56928`, `60266`) where `weighted_binary_attack_prob` (`0.223–0.276`) crossed `candidate_004`'s low `0.22` threshold (plus `uncalibrated rf_binary` reaching `0.324`), **all strictly below `candidate_005`'s validation-governed calibrated `0.35` threshold** (note: in M12's DB, `9 / 13` `MALICIOUS` rows also fell below `0.35`, though `4 / 13` peaked at `0.492–0.547`).

---

## 3. Summary Assessment

1. **No Blind Suppression Applied:** All anomalous/borderline incidents remain visible with full provenance (`direct_ml`, `session_context_inherited`, `uncertain_missing_context`). Cluster B (`fe80::` 15-port discovery probes) demonstrates why hiding `UNCERTAIN_REVIEW` globally would suppress genuine reconnaissance-like signals.
2. **Primary Live Noise Drivers:**
   - Aggressive CSE-2018 DoS thresholds in `candidate_004` (`review_threshold = 0.15` on `multiclass_attack_prob`; `attack_threshold = 0.22`; uncalibrated `rf_binary`).
   - Midstream HTTPS flows lacking initial `SYN` landing in shared `Wi-Fi` fallback scope.
   - Training vs modern live IPv6/HTTP2/QUIC packet-size shift (driving elevated `multiclass_attack_prob ~ 0.25–0.40` across benign Google/Cloudflare/GitHub flows).
