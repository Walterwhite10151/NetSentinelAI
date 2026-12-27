# NetSentinel AI 2.0 — Known Limitations (Post-M15)

1. **Precision vs. Recall Bundle Conflict Remains Unresolved Between `003`, `004`, and `005`:**
   - Default **`candidate_004_cse2018_l3_dos`** (`attack_threshold=0.22`) exceeded the `< 1.0%` false-alarm gate across every M15 live capture: `2.56%` (`30m`, `54/2,113`), `4.28%` (`60m`, `395/9,221`), and `6.46%` (`8m`, `57/883`).
   - Calibrated **`candidate_005_cse2018_l3_cal`** (`attack_threshold=0.35`, tuned on offline CSE-CIC-IDS2018 DoS/Slowloris) still produced **`1.359%` (`12/883`; `2.000%` in post-warmup window)** `MALICIOUS` and **`33.75%` (`298/883`) `UNCERTAIN_REVIEW`** on the M15 warmed live `Wi-Fi` stream.
   - **`candidate_003_cse2018_l3`** stayed within `< 1.0%` overall (`0.906%`, `8/883`) and kept review burden lowest (`10.42%`), but exceeded `1.0%` inside the post-warmup sub-window (`1.060%`, `6/566`), flagged `38.87%` `UNUSUAL_BEHAVIOUR` after `READY` drift began, and carries weaker offline CSE-CIC-IDS2018 DoS recall.
2. **Unlabelled Live LAN Traffic:**
   - Real `Wi-Fi` flows captured on the local pilot workstation have no packet-level ground-truth attack labels; live alert rates represent operational alarm burden on presumed normal ambient workstation traffic rather than labeled FPR/precision.
3. **Dataset Validation Blockers (`BLOCKED` — Unchanged Upstream):**
   - Genuine **`PORT_SCAN`** evaluation remains blocked (`cicresearch.ca` DNS unreachable; absent from acquired CSE-CIC-IDS2018 subset).
   - Host-disjoint **unseen-host `Slowloris`** evaluation remains blocked (`Thursday-15-02-2018` subset contains only single victim IP `172.31.69.25`).
4. **Bounded Queue Saturation Under Severe LAN Bursts:**
   - Single-process synchronous inference (`mean 117.36 ms` batch latency, `max 2,457.85 ms` during spike) saturated the `32`-batch queue (`t = 1,772.72s`) during the `60m` run (`488` flows in `30s`), dropping `5` batches / `91` flows (`0.977%`). Dropping is loudly surfaced (`degraded_monitoring=True`) and latched until acknowledged, not silently hidden.
5. **Slow Secondary-Scope Baseline Warm-Up (`mac_derived`):**
   - Primary `Wi-Fi` fallback scope warmed cleanly (`READY` at `~360s`), whereas secondary peer `mac:a8:93:4a:0d:1a:9b` only accumulated `31` safe flows in `30m` and `186` in `60m`, remaining `WARMING_UP` throughout.
6. **Dashboard Incident View Cap vs. Full SQLite Store:**
   - `DashboardDataService` loads up to `250` active incidents into the live UI snapshot (`reloaded_incidents=250` at restart), whereas the underlying SQLite DB stored `963` deduplicated incidents during the 60m soak. Operators analyzing multi-hour incident history should query `scripts/manage_db.py` or inspect the full SQLite table directly.
7. **Windows AC Idle Sleep Hazard (`STANDBYIDLE = 900s`):**
   - Host AC power scheme defaults to sleeping after `15 minutes` of keyboard/mouse idle; extended unattended monitoring requires either `scripts/run_extended_pilot.py` (which holds Win32 `ES_SYSTEM_REQUIRED` while active) or disabling AC system sleep in Windows Power Options.
