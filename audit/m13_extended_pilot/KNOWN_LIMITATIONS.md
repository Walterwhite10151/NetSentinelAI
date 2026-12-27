# NetSentinel AI 2.0 — Known Limitations (M13 Pilot Baseline)

1. **`30-Minute` & `60-Minute` Live Capture Runs (`BLOCKED` in Interactive Hardware State):**  
   Continuous 30-min (`1,800s`) and 60-min (`3,600s`) live passive captures were blocked in M13 by laptop battery discharge (`BatteryStatus=1`, `45% -> 38%` over `300s`) under the Balanced power profile and interactive turn timing limits. While `300.01s` (`5m`) ran with `0` drops and `scripts/run_extended_pilot.py` is provided for AC-powered runs, multi-hour soak stability remains unmeasured.
2. **`PORT_SCAN` Zero Real-Data Validation (`BLOCKED`):**  
   Re-verification confirmed `http://cicresearch.ca/CICDataset/CIC-IDS-2017/` fails DNS resolution (`socket.gaierror [Errno 11001]`), while CSE-CIC-IDS2018 contains zero `PORT_SCAN`-labeled scenarios (`BruteForce`, `DoS`, `Web`, `Infiltration`, `Botnet`, `DDoS` only). Note: live LAN telemetry in M12 did surface unlabelled link-local IPv6 multi-port SYN-RST probes (`fe80::...` ports `7547–8443`) under `UNCERTAIN_REVIEW`, which cannot serve as ground-truth classification metrics.
3. **Unseen-Host `Slowloris` Evaluation (`BLOCKED`):**  
   CSE-CIC-IDS2018 `Thursday-15-02-2018` Slowloris PCAP captures connect only one attacker (`18.217.165.70`) and one victim (`172.31.69.25`), and processed CSVs omit IP/port columns. No independent unseen-victim `Slowloris` PCAP exists in the official reachable S3 inventory.
4. **Live `Wi-Fi` False-Positive / Review Volume Under `candidate_004`:**  
   Because `candidate_004_cse2018_l3_dos` uses `attack_threshold = 0.22`, `review_threshold = 0.15`, and uncalibrated `rf_binary`, modern Google/Cloudflare/GitHub IPv6 HTTPS traffic produced `36` `UNCERTAIN_REVIEW` and `5` `MALICIOUS` alerts in `300s` (`81` `UNCERTAIN_REVIEW` and `13` `MALICIOUS` in M12 browser capture). Operators prioritizing calibrated precision should switch explicitly to `candidate_005_cse2018_l3_cal` (`attack_threshold = 0.35`, all 4 supervised models calibrated).
5. **Cold-Start & Midstream Fallback Mixing on Unmanaged Networks:**  
   Without pre-configured MAC/device registry mappings, midstream TCP and stateless UDP flows fall back to interface scope (`Wi-Fi`), mixing heterogeneous endpoint rates into one baseline and delaying isolated peer warm-up (`mac:a8:93:4a:0d:1a:9b` reached only `2/200` safe `NORMAL` samples in `300s`).
6. **Runtime Profile Switch Latency in Live Browser:**  
   Switching full ML bundles (`candidate_004` -> `candidate_005` -> `candidate_003`) in the Streamlit sidebar synchronizes pipeline teardown + `joblib` deserialization, requiring a few seconds per switch during which single-shot browser interactions must allow backend rerun completion (resolved in M13 `Model Insights` DOM rendering, verified across all 3 candidates).
