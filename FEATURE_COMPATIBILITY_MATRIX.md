# NETSENTINEL AI 2.0 — Canonical Feature Compatibility Matrix

**Author:** Krish (Dataset Engineering, Feature Engineering & Preprocessing)  
**Authoritative Schema:** `detection/schema.py` & `FEATURE_SCHEMA.md` (Version `2.0.0`)  
**Schema SHA-256 Hash:** `6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`  
**Live Collector Audited:** `agent/platform_adapter.py`, `agent/flow_aggregator.py`, `agent/window_aggregator.py` (merged commit `68c7454`)

---

## 1. Critical Audit Findings (Issues A–D + Contract Notes)

### A. Byte & Packet-Length Definitions (`total_fwd_bytes`, `total_bwd_bytes`, `packet_len_*`)
- **Authoritative Standard (`FEATURE_SCHEMA.md` & `detection/schema.py`):** IP-layer total length (**L3 IP header + L4 transport header + L4 payload**), **excluding** L2 Ethernet framing, clamped to `[0, 65535]` per packet.
- **Actual Live Collector (`agent/platform_adapter.py` lines 206–226):**
  - IPv4: `ip_layer.len` (L3 total length, fallback `len(ip_layer)`), clamped to `[0, 65535]`.
  - IPv6: `40 + ip_layer.plen` (L3 total length, fallback `len(ip_layer)`), clamped to `[0, 65535]`.
  - Matches the authoritative schema **exactly**.
- **Dataset Compatibility Warning:**
  - **CIC-IDS2017 / CSE-CIC-IDS2018 CSVs (CICFlowMeter):** `Total Length of Fwd Packets` / `TotLen Fwd Pkts` and packet length columns measure **L4 payload bytes**, NOT L3 IP-layer total bytes (systematic offset of ~40 bytes IPv4+TCP, ~52–60 bytes with TCP options, ~28 bytes IPv4+UDP, ~60+ bytes IPv6). **Never mix CSV payload-byte rows with live/PCAP IP-layer-byte rows.**
  - **UNSW-NB15 CSVs (Argus/Bro):** `sbytes`/`dbytes` are transaction byte totals from Argus/Bro and lack `std`/`min`/`max` packet length columns.
  - **Resolution:** Mark CIC CSV runs with `byte_semantics="l4_payload_only"` (training compatibility warning) and prefer **PCAP replay** through `agent/flow_aggregator.py` (`byte_semantics="l3_ip_total"`) for live-equivalent production training.

### B. Packet vs Byte Ratio (`down_up_ratio`)
- **Authoritative Standard:** Strictly the **byte ratio** `total_bwd_bytes / max(total_fwd_bytes, 1.0)`, clipped to `[0.0, 1000.0]`.
- **Trap in CIC-IDS2017 / CSE-CIC-IDS2018 CSVs:** CICFlowMeter's `Down/Up Ratio` column is an **integer-floored packet ratio** (`floor(Total Bwd Packets / Total Fwd Packets)`).
- **Resolution:** `data_pipeline/feature_engineering.py` **ignores** any pre-computed `Down/Up Ratio` column and **always recomputes** `total_bwd_bytes / max(total_fwd_bytes, 1.0)` clipped to `[0.0, 1000.0]` for both `RawNetworkFlow` and dataset CSV records.

### C. Destination-Port Window Feature (`src_unique_dst_ports_window`)
- **Authoritative Standard:** Number of distinct `dst_port` values contacted by `src_ip` within a rolling **60-second** window, bounded in `[1.0, 65535.0]`.
- **Live Collector (`agent/window_aggregator.py` & `agent/flow_aggregator.py` lines 273–277):**
  - Updated **only on forward initiator packets** for `TCP` and `UDP`.
  - Uses bounded per-`src_ip` `OrderedDict[int, float]` sliding window (default `window_seconds=60.0`, `max_tracked_sources=10_000`, `max_ports_per_source=65_535`).
  - Subtle note: on `ICMP`/`OTHER` flows, `get_unique_port_count(src_ip, now=acc.last_ts)` returns `1` unless the same `src_ip` also initiated TCP/UDP flows within the last 60s.
- **Dataset Reconstructability:**
  - **Raw PCAP Replay:** **SUPPORTED** (exact parity via `agent/window_aggregator.py`).
  - **Timestamped CSVs with `src_ip` + `dst_port` + `timestamp`** (e.g., CIC-IDS2017 `GeneratedLabelledFlows` / `TrafficLabelling` CSVs, raw `UNSW-NB15_1..4.csv` with `srcip`/`dsport`/`Stime`): **SUPPORTED** (reconstructed chronologically using our deterministic sliding-window tracker in `data_pipeline/feature_engineering.py`, matching `WindowAggregator`'s forward TCP/UDP semantics).
  - **Anonymized CSVs lacking `src_ip` or `timestamp`** (e.g., CIC-IDS2017 `MachineLearningCSV.zip`, most CSE-CIC-IDS2018 ML CSVs, UNSW-NB15 pre-split train/test CSVs): **UNSUPPORTED**. Marked explicitly as unsupported in the conversion report — **never fabricated**. (Any fallback constant such as `1.0` must be explicitly opted into by the caller via configuration and logged as imputed/degraded parity, never silent.)

### D. Feature Bounds & Contract Alignment
- **Previous Phase 1 Audit Discrepancy:** Resolved prior to this branch (`PHASE_1_TECHNICAL_AUDIT.md` Section 11). `FEATURE_SCHEMA.md` and `detection/schema.py` now **agree** on:
  - `flow_duration_ms`, `flow_iat_mean_ms`, `flow_iat_std_ms`, `fwd_iat_mean_ms`, `bwd_iat_mean_ms`: `[0.0, 86_400_000.0]` ms (24 hours).
  - `total_fwd_packets`, `total_bwd_packets`, `flow_packets_per_sec`: `[0.0, 1e9]`.
  - `total_fwd_bytes`, `total_bwd_bytes`, `flow_bytes_per_sec`: `[0.0, 1e12]`.
  - `fwd/bwd_packet_len_mean/std`, `packet_len_min/max`: `[0.0, 65535.0]` bytes.
  - TCP flag ratios: `[0.0, 1.0]`.
  - `down_up_ratio`: `[0.0, 1000.0]`.
  - `dst_port_bucket`: discrete `{0.0, 1.0, 2.0}`.
  - `is_tcp`, `is_udp`, `is_icmp`: binary `{0.0, 1.0}`, mutually exclusive (`sum <= 1.0`).
  - `src_unique_dst_ports_window`: `[1.0, 65535.0]`.
- **Minor Gaps Observed (No Shared Contract Modified):**
  1. **Ownership label mismatch in repo docs:** `PROJECT_ARCHITECTURE.md`, `FEATURE_SCHEMA.md`, `INTEGRATION_CONTRACT.md`, and `README.md` still list *Divy* as Layer 2 (Preprocessing) owner and *Krish* as Layer 5 (Dashboard) owner, whereas the active team assignment assigns *Krish* to Dataset Engineering & Preprocessing and *Divy* to Dashboard. Martin should update the doc headers during PR review.
  2. **`RawNetworkFlow` upper bounds:** `detection/contracts.py` validates `ge=0.0` for counters/lengths/IATs but does **not** enforce `schema.py` upper bounds (e.g., `86_400_000.0` ms, `65535.0` bytes, `1e9`/`1e12`) or `syn_count <= total_packets`. Our preprocessor validates and handles out-of-range values explicitly.
  3. **TCP `SYN+ACK` counting:** `agent/flow_aggregator.py` increments **both** `syn_count` and `ack_count` on `SYN+ACK` packets. CICFlowMeter v3/v4 counts per-packet flags similarly on newer builds, but older CIC-IDS2017 CSV releases have reported quirks in `SYN`/`ACK` flag counting. Documented as a residual CSV-to-live difference.
  4. **Zero-packet edge case:** If a malformed `RawNetworkFlow` has `total_fwd_packets + total_bwd_packets == 0`, TCP flag ratios use `max(total_packets, 1)` = `1` (yielding `0.0` when counts are `0`), and validation flags the structural contradiction (`packets == 0` with bytes/flags `> 0`).
  5. **Schema version & hash:** Unchanged (`2.0.0`, `6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`).

---

## 2. Full 28-Feature Compatibility Matrix

| # | Feature Name | Mathematical Definition | Unit | Dtype | Live Source (`RawNetworkFlow`) | Calculation Method | CIC-IDS2017 / 2018 CSV | UNSW-NB15 CSV | Missing-Value Policy | Physical Bounds | Train/Live Compatibility |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `flow_duration_ms` | `t_last - t_first` | ms | `float64` | `flow_duration_ms` | Direct (ms); `0.0` for 1-pkt flows | Available (`Flow Duration`, **µs × 1e-3**) | Available (`dur`, **s × 1e3**) | Reject or impute (train median) per policy | `[0.0, 86400000.0]` | **HIGH** (unit conversion required) |
| 2 | `total_fwd_packets` | `count(src → dst)` | count | `float64` | `total_fwd_packets` | Direct count | Available (`Total Fwd Packets` / `Tot Fwd Pkts`) | Available (`spkts`) | Reject or impute | `[0.0, 1e9]` | **HIGH** (mid-stream direction caveat) |
| 3 | `total_bwd_packets` | `count(dst → src)` | count | `float64` | `total_bwd_packets` | Direct count (`0.0` if unidir) | Available (`Total Backward Packets` / `Tot Bwd Pkts`) | Available (`dpkts`) | Reject or impute | `[0.0, 1e9]` | **HIGH** (mid-stream direction caveat) |
| 4 | `total_fwd_bytes` | `sum(ip_len_fwd)` | bytes | `float64` | `total_fwd_bytes` | Sum of L3+L4+payload bytes | **CAVEAT** (`Total Length of Fwd Packets`: L4 payload only!) | **CAVEAT** (`sbytes`: Argus/Bro bytes) | Reject or impute | `[0.0, 1e12]` | **HIGH (PCAP)** / **MEDIUM (CSV payload skew)** |
| 5 | `total_bwd_bytes` | `sum(ip_len_bwd)` | bytes | `float64` | `total_bwd_bytes` | Sum of L3+L4+payload bytes | **CAVEAT** (`Total Length of Bwd Packets`: L4 payload only!) | **CAVEAT** (`dbytes`: Argus/Bro bytes) | Reject or impute | `[0.0, 1e12]` | **HIGH (PCAP)** / **MEDIUM (CSV payload skew)** |
| 6 | `flow_bytes_per_sec` | `(fwd_b + bwd_b) / max(dur_ms / 1000, 1e-3)` | B/s | `float64` | Derived from #1,#4,#5 | Always recomputed with `1e-3` s floor | **Recompute** (raw col has `Inf`/`NaN`) | **Recompute** from `sbytes`,`dbytes`,`dur` | Recompute from components; else policy | `[0.0, 1e12]` | **HIGH** (if recomputed) |
| 7 | `flow_packets_per_sec` | `(fwd_p + bwd_p) / max(dur_ms / 1000, 1e-3)` | pkt/s | `float64` | Derived from #1,#2,#3 | Always recomputed with `1e-3` s floor | **Recompute** (raw col has `Inf`/`NaN`) | **Recompute** from `spkts`,`dpkts`,`dur` | Recompute from components; else policy | `[0.0, 1e9]` | **HIGH** (if recomputed) |
| 8 | `fwd_packet_len_mean` | `mean(ip_len_fwd)` (`0.0` if `fwd_p == 0`) | bytes | `float64` | `fwd_pkt_len_mean` | Welford online mean | **CAVEAT** (`Fwd Packet Length Mean`: L4 payload) | **CAVEAT** (`smean`: Argus/Bro mean) | `0.0` if `fwd_p == 0`, else policy | `[0.0, 65535.0]` | **HIGH (PCAP)** / **MEDIUM (CSV skew)** |
| 9 | `fwd_packet_len_std` | `std(ip_len_fwd, ddof=0)` (`0.0` if `fwd_p < 2`) | bytes | `float64` | `fwd_pkt_len_std` | Welford `sqrt(M2/N)` | Available (`Fwd Packet Length Std`, note `ddof=1` vs `0` minor diff for small N) | **UNSUPPORTED** (missing) | `0.0` if `fwd_p < 2`, else unsupported/policy | `[0.0, 65535.0]` | **HIGH (PCAP)** / **UNSUPPORTED (UNSW CSV)** |
| 10 | `bwd_packet_len_mean` | `mean(ip_len_bwd)` (`0.0` if `bwd_p == 0`) | bytes | `float64` | `bwd_pkt_len_mean` | Welford online mean | **CAVEAT** (`Bwd Packet Length Mean`: L4 payload) | **CAVEAT** (`dmean`: Argus/Bro mean) | `0.0` if `bwd_p == 0`, else policy | `[0.0, 65535.0]` | **HIGH (PCAP)** / **MEDIUM (CSV skew)** |
| 11 | `bwd_packet_len_std` | `std(ip_len_bwd, ddof=0)` (`0.0` if `bwd_p < 2`) | bytes | `float64` | `bwd_pkt_len_std` | Welford `sqrt(M2/N)` | Available (`Bwd Packet Length Std`) | **UNSUPPORTED** (missing) | `0.0` if `bwd_p < 2`, else unsupported/policy | `[0.0, 65535.0]` | **HIGH (PCAP)** / **UNSUPPORTED (UNSW CSV)** |
| 12 | `packet_len_min` | `min(ip_len_all)` | bytes | `float64` | `pkt_len_min` | Running minimum | **CAVEAT** (`Min Packet Length`: L4 payload) | **UNSUPPORTED** (missing) | Reject or policy | `[0.0, 65535.0]` | **HIGH (PCAP)** / **MEDIUM (CIC)** / **UNSUPPORTED (UNSW)** |
| 13 | `packet_len_max` | `max(ip_len_all)` | bytes | `float64` | `pkt_len_max` | Running maximum (clamped 65535) | **CAVEAT** (`Max Packet Length`: L4 payload) | **UNSUPPORTED** (missing) | Reject or policy | `[0.0, 65535.0]` | **HIGH (PCAP)** / **MEDIUM (CIC)** / **UNSUPPORTED (UNSW)** |
| 14 | `flow_iat_mean_ms` | `mean(Δt_all)` (`0.0` if `pkts < 2`) | ms | `float64` | `flow_iat_mean_ms` | Welford online mean (ms) | Available (`Flow IAT Mean`, **µs × 1e-3**) | **UNSUPPORTED** (only per-dir `sinpkt`/`dinpkt`) | `0.0` if `pkts < 2`, else policy | `[0.0, 86400000.0]` | **HIGH (CIC/PCAP)** / **UNSUPPORTED (UNSW)** |
| 15 | `flow_iat_std_ms` | `std(Δt_all, ddof=0)` (`0.0` if `pkts < 3`) | ms | `float64` | `flow_iat_std_ms` | Welford `sqrt(M2/N)` (ms) | Available (`Flow IAT Std`, **µs × 1e-3**) | **UNSUPPORTED** (missing) | `0.0` if `pkts < 3`, else policy | `[0.0, 86400000.0]` | **HIGH (CIC/PCAP)** / **UNSUPPORTED (UNSW)** |
| 16 | `fwd_iat_mean_ms` | `mean(Δt_fwd)` (`0.0` if `fwd_p < 2`) | ms | `float64` | `fwd_iat_mean_ms` | Welford online mean (ms) | Available (`Fwd IAT Mean`, **µs × 1e-3**) | Available (`sinpkt`, ms) | `0.0` if `fwd_p < 2`, else policy | `[0.0, 86400000.0]` | **HIGH** (unit check) |
| 17 | `bwd_iat_mean_ms` | `mean(Δt_bwd)` (`0.0` if `bwd_p < 2`) | ms | `float64` | `bwd_iat_mean_ms` | Welford online mean (ms) | Available (`Bwd IAT Mean`, **µs × 1e-3**) | Available (`dinpkt`, ms) | `0.0` if `bwd_p < 2`, else policy | `[0.0, 86400000.0]` | **HIGH** (unit check) |
| 18 | `syn_flag_ratio` | `syn_count / max(total_pkts, 1)` (`0.0` non-TCP) | ratio | `float64` | `syn_count` | Divided by total packets | Derived (`SYN Flag Count / total_pkts`); quirk caveat | **UNSUPPORTED** (missing) | `0.0` for non-TCP; else unsupported/policy | `[0.0, 1.0]` | **HIGH (PCAP)** / **MEDIUM (CIC)** / **UNSUPPORTED (UNSW)** |
| 19 | `ack_flag_ratio` | `ack_count / max(total_pkts, 1)` (`0.0` non-TCP) | ratio | `float64` | `ack_count` | Divided by total packets | Derived (`ACK Flag Count / total_pkts`); quirk caveat | **UNSUPPORTED** (missing) | `0.0` for non-TCP; else unsupported/policy | `[0.0, 1.0]` | **HIGH (PCAP)** / **MEDIUM (CIC)** / **UNSUPPORTED (UNSW)** |
| 20 | `fin_flag_ratio` | `fin_count / max(total_pkts, 1)` (`0.0` non-TCP) | ratio | `float64` | `fin_count` | Divided by total packets | Derived (`FIN Flag Count / total_pkts`) | **UNSUPPORTED** (missing) | `0.0` for non-TCP; else unsupported/policy | `[0.0, 1.0]` | **HIGH (PCAP)** / **MEDIUM (CIC)** / **UNSUPPORTED (UNSW)** |
| 21 | `rst_flag_ratio` | `rst_count / max(total_pkts, 1)` (`0.0` non-TCP) | ratio | `float64` | `rst_count` | Divided by total packets | Derived (`RST Flag Count / total_pkts`) | **UNSUPPORTED** (missing) | `0.0` for non-TCP; else unsupported/policy | `[0.0, 1.0]` | **HIGH (PCAP)** / **MEDIUM (CIC)** / **UNSUPPORTED (UNSW)** |
| 22 | `psh_flag_ratio` | `psh_count / max(total_pkts, 1)` (`0.0` non-TCP) | ratio | `float64` | `psh_count` | Divided by total packets | Derived (`PSH Flag Count / total_pkts`) | **UNSUPPORTED** (missing) | `0.0` for non-TCP; else unsupported/policy | `[0.0, 1.0]` | **HIGH (PCAP)** / **MEDIUM (CIC)** / **UNSUPPORTED (UNSW)** |
| 23 | `down_up_ratio` | `clip(bwd_bytes / max(fwd_bytes, 1.0), 0, 1000)` | ratio | `float64` | Derived from #4,#5 | Always recomputed from bytes | **TRAP: DO NOT COPY** `Down/Up Ratio` (packet ratio); recompute! | Recompute from `dbytes`/`sbytes` | Recompute from bytes | `[0.0, 1000.0]` | **HIGH** (when recomputed) |
| 24 | `dst_port_bucket` | `0` (`0–1023`), `1` (`1024–49151`), `2` (`49152–65535`) | enum | `float64` | `dst_port` | Deterministic bucket map | Available (`Destination Port` / `Dst Port`) | Available (`dsport`) | Reject or policy | `{0.0, 1.0, 2.0}` | **HIGH** |
| 25 | `is_tcp` | `1.0` if TCP else `0.0` | binary | `float64` | `protocol` | One-hot (mutual exclusion) | Available (`Protocol == 6`) | Available (`proto == 'tcp'`) | Derived from `protocol` | `{0.0, 1.0}` | **HIGH** |
| 26 | `is_udp` | `1.0` if UDP else `0.0` | binary | `float64` | `protocol` | One-hot (mutual exclusion) | Available (`Protocol == 17`) | Available (`proto == 'udp'`) | Derived from `protocol` | `{0.0, 1.0}` | **HIGH** |
| 27 | `is_icmp` | `1.0` if ICMP/ICMPv6 else `0.0` | binary | `float64` | `protocol` | One-hot (mutual exclusion) | Available (`Protocol in {1, 58}`) | Available (`proto in {'icmp','icmp6'}`) | Derived from `protocol` | `{0.0, 1.0}` | **HIGH** |
| 28 | `src_unique_dst_ports_window` | Distinct `dst_port`s per `src_ip` in rolling 60s window | count | `float64` | `src_unique_dst_ports_window` | `WindowAggregator` (60s, fwd TCP/UDP) | **CONDITIONAL:** Reconstructable from `TrafficLabelling` CSVs (has `Source IP`+`Timestamp`+`Dst Port`); **UNSUPPORTED** in `MachineLearningCSV` & most 2018 ML CSVs | **CONDITIONAL:** Reconstructable from raw `UNSW-NB15_1..4.csv`; **UNSUPPORTED** in pre-split CSVs | Marked `UNSUPPORTED` (never silently fabricated) | `[1.0, 65535.0]` | **HIGH (PCAP)** / **CONDITIONAL (CSV w/ IPs+ts)** / **UNSUPPORTED (anon CSV)** |

---

## 3. Summary Count by Dataset Source

| Source | Exact Parity | Available w/ Caveat (Recompute/Byte-Layer) | Unsupported (Must Flag) |
|---|---|---|---|
| **Live `RawNetworkFlow` / PCAP Replay** | 28 / 28 | 0 | 0 |
| **CIC-IDS2017 `TrafficLabelling` CSV** | 12 / 28 | 16 / 28 (L4 payload bytes, flag quirks, `ddof`, recomputed rates/ratio & window) | 0 (if `src_ip`, `dst_port`, `timestamp` present) |
| **CIC-IDS2017 `MachineLearningCSV` / Most 2018 ML CSVs** | 12 / 28 | 15 / 28 (L4 payload bytes, flag quirks, `ddof`, recomputed rates/ratio) | **1 / 28** (`src_unique_dst_ports_window`) |
| **UNSW-NB15 Raw 4-file CSVs** | 6 / 28 | 11 / 28 (Argus/Bro bytes, unit conversions, recomputed rates/ratio & window) | **11 / 28** (all 5 TCP flag ratios, `fwd/bwd_packet_len_std`, `packet_len_min/max`, `flow_iat_mean_ms`, `flow_iat_std_ms`) |
| **UNSW-NB15 Pre-split Train/Test CSVs** | 6 / 28 | 10 / 28 (Argus/Bro bytes, unit conversions, recomputed rates/ratio) | **12 / 28** (same 11 above + `src_unique_dst_ports_window`) |
