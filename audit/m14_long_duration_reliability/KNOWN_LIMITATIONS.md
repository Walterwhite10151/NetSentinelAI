# NetSentinel AI 2.0 — Known Limitations (M14 Baseline)

1. **`30-Minute` and `60-Minute` AC Live Captures Not Completed (`BLOCKED`):**  
   Direct hardware inspection showed `PowerOnline = False`, `Discharging = True`, **`31%` battery**, and DC idle sleep configured at `2,700s` (`45 minutes`). Per user direction (`ask_question`), AC wait was skipped; continuous `30-minute` and `60-minute` runs are strictly recorded as `BLOCKED` rather than extrapolated.
2. **Default Bundle (`candidate_004`) vs. Precision (`003` / `005`) Trade-off:**  
   Under identical controlled `223`-flow normal live `Wi-Fi` traffic (`180.44s`), current default `candidate_004_cse2018_l3_dos` fired `7` false `MALICIOUS` alerts (`3.14%`), failing the `< 1.0%` precision gate, whereas `candidate_005_cse2018_l3_cal` reduced this to `1` (`0.45%`, `85.7%` reduction) and `candidate_003_cse2018_l3` produced `0` (`0.00%`). Default was intentionally preserved unchanged (`004`), so pilot operators prioritizing low false-positive burden must pass `--model-profile candidate_005_cse2018_l3_cal` or `candidate_003_cse2018_l3`.
3. **Multiclass Review Inflation in `candidate_005` on Live HTTPS Traffic:**  
   On the same `223` live flows, `candidate_005`'s M8 DoS-retrained multiclass model assigned `multiclass_attack_prob >= 0.15` (`review_threshold`) to `18` HTTPS flows that `candidate_003` scored `NORMAL`, driving `UNCERTAIN_REVIEW` volume from `29` (`13.00%`) up to `54` (`24.22%`).
4. **Slow Cold-Start Warm-Up on Selective LAN Scopes:**  
   Across `180s`–`300s` of typical live `Wi-Fi` browsing, neither `Wi-Fi` (`154–197` flows) nor peer scope `mac:a8:93:4a:0d:1a:9b` (`2–26` flows) crossed the `200`-flow `NORMAL` warm-up gate cleanly, keeping baselines in `WARMING_UP`.
5. **Unchanged Dataset Validation Blockers:**  
   Genuine `PORT_SCAN` validation (`cicresearch.ca` DNS unreachable; absent in CSE-CIC-IDS2018) and unseen-host `Slowloris` validation (`Thursday-15-02-2018` single victim `172.31.69.25`) remain blocked by dataset availability.
6. **Hardware/Throughput Bounds:**  
   Single-process PCAP batch processing measured `181.9–230.6 ms` mean batch latency (`005` / `004` vs `003`), supporting typical local workstation Wi-Fi loads (`0` drops across `24,122` pkts) but requiring explicit `degraded_monitoring` surfacing above sustained `~250+ flows/sec` bursts.
