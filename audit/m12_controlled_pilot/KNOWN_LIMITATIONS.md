# NetSentinel AI 2.0 — Known Limitations (M12 Pilot Baseline)

This document records verified operational constraints and unresolved evaluation gaps as of M12 (`feature/martin-controlled-local-pilot`, commit `12ff052b66222c015eaecc024c0c5815a2199a40`).

---

## 1. Long-Duration Live Capture Coverage (`NOT RUN`)
- M12 verified continuous genuine `Wi-Fi` passive capture for **`180.35s`** (`895` packets, `170` flows, `0` drops) plus a `3,556`-flow PCAP replay burst (`252.97 flows/sec`).
- Continuous **`30-minute`** and **`1-hour`** live passive capture runs were **not executed** during M12 interactive milestone constraints and are marked `NOT RUN` in `PILOT_ACCEPTANCE_MATRIX.md`. Long-term multi-hour stability on the target Windows host remains to be observed directly during the pilot window.

## 2. M12 Browser Harness Timeout on Page 6 (`PARTIAL` / `BLOCKED`)
- During live Chrome browser verification on `http://localhost:8511`, Pages 1–5 (`Overview`, `Live Network Monitor`, `Device Behaviour`, `Threat Detection`, upgraded `Incident History`) loaded and interacted cleanly with `hasTraceback: false`.
- Transitioning to Page 6 (`Model Insights` + switching to `candidate_005`) hit `BROWSER_HARNESS_OP_TIMEOUT` (`webview_browser` `OP_TIMEOUT`) in M12 and is therefore honestly recorded as **BLOCKED** inside the M12 browser run (`PARTIAL` overall when paired with M11's verified `candidate_004` Model Insights screenshot and automated `AppTest` coverage).

## 3. Dataset, Model & Class Coverage Gaps (Inherited from M6–M11)
1. **`PORT_SCAN` Zero Test Support (`NOT VERIFIED`):** All three CSE-2018 candidate bundles define the 6-class schema including `PORT_SCAN`, but the available CSE-2018 PCAP subset contains zero genuine `PORT_SCAN`-labeled evaluation flows. Six-class operational detection of `PORT_SCAN` is not established on real traffic.
2. **CIC-IDS2017 Unavailable (`BLOCKED`):** Official CIC-IDS2017 raw PCAPs and TrafficLabelling CSVs remain unacquired on this machine; cross-dataset CIC-2017 validation is incomplete.
3. **`candidate_004_cse2018_l3_dos` Binary RF Calibration & Threshold Trade-off:** `rf_binary` uses `uncalibrated_fallback` (`requested_method='none'`), and its aggressive validation threshold (`0.22`) increases live noise compared with `candidate_005_cse2018_l3_cal` (`attack_threshold=0.35`, all 4 supervised estimators calibrated).
4. **Slowloris Unseen-Host Generalization:** Host-disjoint Slowloris evaluation in M10–M11 showed significant recall sensitivity across unseen hosts; operators should rely on multi-evidence review (`UNCERTAIN_REVIEW` / `UNUSUAL_BEHAVIOUR`) rather than expecting uniform recall across unseen server roles.
5. **Cold-Start False Alarm / Warm-Up Delay:** Newly discovered device scopes exhibit elevated `UNUSUAL_BEHAVIOUR` / `UNCERTAIN_REVIEW` flags until accumulating `200` safe `NORMAL` samples (`WARMING_UP` -> `READY`). During the `180.35s` Wi-Fi run, neither active scope reached `200` safe `NORMAL` flows (`warmup_sample_rows = 128` total across `2` scopes), confirming cold-start alerts must remain non-confirmed triage cues.

## 4. Device Identity & Network Scope Limitations
- **MAC-Derived Identity Is Not Physical Verification:** Randomized or spoofable MAC addresses (`mac:...`) and shared NAT/gateway interfaces (`Wi-Fi`) prevent cryptographic attribution of physical device ownership from passive L2/L3 headers alone. NetSentinel never promotes MAC-derived or `default_device_id` scopes to `Verified`.
- **Encrypted Payload Blindness:** Under passive-only TLS/QUIC monitoring, NetSentinel computes L3 IP header + transport + window metadata features (`l3_ip_total`) and does not decrypt payload content or inject active probes.

## 5. Burst Throughput Ceiling
- Sustained offline PCAP batch inference throughput measured **`252.97 flows/sec`** (`p99 = 642.15 ms` for `128`-flow batches). Sustained bursts exceeding pipeline drain capacity trigger bounded queue overflow (`max_pending_batches = 32`), intentionally surfacing `Degraded Monitoring` rather than masking packet/batch drops with unbounded memory growth.
