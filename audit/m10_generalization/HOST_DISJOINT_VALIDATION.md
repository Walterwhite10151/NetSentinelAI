# NetSentinel AI 2.0 — Host-Disjoint Validation Report (M10)

> **Milestone**: M10 — Generalization, Calibration and Cold-Start Robustness  
> **Classification**: **PARTIALLY VERIFIED** (Zero-victim-host-overlap verified on `BOTNET + NORMAL`; unseen-host `Slowloris` validation **BLOCKED** by single-victim CSE-CIC-IDS2018 source availability)

---

## 1. Host Overlap Audit of Existing `cse2018_l3_v2` Splits

Inspected via `summarize_split_host_overlap()` in `training/dataset_preparer.py`:
- **Dataset Path**: `D:\NetSentinelDatasets\prepared\cse2018_l3_v2\`
- **Split Strategy**: Within-stratum chronological (`train` 70% / `val` 15% / `test` 15% with 5-row embargo) across 9 source strata.
- **Pairwise `source_file` Overlap**: `is_host_disjoint = False` — all `9` source strata (`Thursday-15-02::DoS attacks-Slowloris`, `Thursday-15-02::DoS attacks-GoldenEye`, `Thursday-15-02::Benign`, `.12`, `.26`, `.26a`, `.28`, `Wed-14`, `Thu-01-03 Benign`) appear in all three (`train`, `val`, `test`) partitions (`train∩val = 9`, `train∩test = 9`, `val∩test = 9`).
- **Exception (Held-Out BOTNET PCAP)**: `Friday-02-03-2018_172.31.69.29.pcap` (`39,898` flows) was strictly excluded from `cse2018_l3_v2` and evaluated purely as an unseen target host.

---

## 2. Slowloris Unseen-Host Investigation

Inspected all genuine PCAPs in `D:\NetSentinelDatasets\CSE-CIC-IDS2018\pcaps\`:
- **Slowloris Source Inventory**: All **`14,580 / 14,580`** Slowloris flows in `Thursday-15-02-2018_UCAP172.31.69.25.pcap` connect **exactly one attacker IP (`18.217.165.70`)** and **exactly one victim IP (`172.31.69.25`)** across `7,248` distinct ephemeral client ports.
- **Result (`slowloris_unseen_host_feasible = False`)**: **BLOCKED** — A genuinely unseen Slowloris victim-host or unseen Slowloris attacker-host experiment **cannot** be constructed from the acquired CSE-CIC-IDS2018 dataset without fabricating hosts.
- **Observed Cross-Exposure Gap**:
  - Zero Slowloris training exposure (`c003`, leaving `.25` Slowloris completely unseen during training): `op_R = 0.135254` (`1,972 / 14,580`, `2,489` overconfident `NORMAL` misses) on `.25` PCAP.
  - Within-victim temporal/split exposure (`c004` / `c005`, same victim `.25` across non-overlapping splits): `op_R = 0.590219` (`c004`) / `0.478078` (`c005`) on `v2/test.npz`, and `0.925514` (`c004`) on `.25` PCAP. Because victim IP `.25` & attacker IP `18.217.165.70` overlap between train and test, `.25` Slowloris metrics MUST NOT be cited as cross-host generalization.

---

## 3. Genuine Zero-Victim-Host-Overlap Experiment (`enforce_host_disjoint=True`)

Implemented `enforce_host_disjoint=True`, explicit `split_roles`, and `summarize_split_host_overlap()` in `training/dataset_preparer.py` and executed `cse2018_strict_victim_host_disjoint_audit`:

| Split | Target Victim Host(s) | Split Size | Exact Subtype-by-Host Breakdown |
|---|---|---:|---|
| **`train`** | `172.31.69.25`, `172.31.69.26`, `172.31.69.28` | **56,800** | `.25`: `Benign=452, GoldenEye=27,574, Slowloris=7,913`<br>`.26`: `Benign=4,241, Bot=14,870`<br>`.28`: `Benign=1,541, Brute Force -Web=209` |
| **`val`** | `172.31.69.12` | **9,867** | `.12`: `Benign=4,877, Bot=4,990` |
| **`test`** | `172.31.69.29` | **23,159** | `.29`: `Benign=8,243, Bot=14,916` |

- **Verified Disjointness**: `is_host_disjoint = True` (`train∩val = []`, `train∩test = []`, `val∩test = []`).
- **Held-Out Unseen Victim `.29` Pipeline Evaluation** (`Friday-02-03-2018_172.31.69.29.pcap`, full `39,898` flows incl. teardown fragments):
  - `c003`: `op_R = 0.998826`, `dir_ML_R = 0.499413`, `FP = 3` (`op_FPR = 0.000297`), `op_F1 = 0.999362`
  - `c004`: `op_R = 0.998624`, `dir_ML_R = 0.499312`, `FP = 26` (`op_FPR = 0.002575`), `op_F1 = 0.998875`
  - `c005`: `op_R = 0.998356`, `dir_ML_R = 0.499183`, `FP = 9` (`op_FPR = 0.000891`), `op_F1 = 0.999027`
