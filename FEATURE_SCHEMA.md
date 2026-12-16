# NETSENTINEL AI 2.0 — Canonical Feature Schema

**Schema Version:** `2.0.0`  
**Owner:** Martin Patel (Architecture) & Divy (Feature Engineering Implementation)  
**Upstream Source:** Vivek (Network Collector -> `RawNetworkFlow`)

---

## 1. Design Goals & Scope

All features in the canonical matrix MUST be:
1. **Cross-platform:** Computable from standard IP/transport packet headers, timestamps, and bidirectional flow counters on Windows, Linux, and macOS without requiring kernel drivers or proprietary SDKs.
2. **Numeric & Finite:** Converted by Divy's preprocessor to `float64` with **no `NaN`, `±inf`, or unencoded strings** before reaching `DetectionEngine`.
3. **Scale & Semantic Consistency:**
   - **Byte & Packet Length Standard (Crucial):** All byte measurements (`total_fwd_bytes`, `total_bwd_bytes`, `packet_len_min`, `packet_len_max`, `fwd_packet_len_mean`, `bwd_packet_len_mean`, `fwd_packet_len_std`, `bwd_packet_len_std`) MUST represent **IP-layer total length (L3 IP header + L4 transport header + L4 payload)**, excluding L2 Ethernet framing.
   - **Units:** Durations and inter-arrival times are in **milliseconds (ms)**. Throughput is in **Bytes/second (B/s)** and **Packets/second (pkt/s)**. Ratios are normalized in `[0.0, 1.0]` or explicit bounds.
   - **Maximum Flow Duration:** The canonical physical upper bound for a single flow duration is fixed at **`86,400,000.0` ms (24 hours)**. Flows exceeding 24 hours must be timed out and emitted by Vivek's collector.
   - **Down/Up Ratio Standard:** Defined strictly as the **byte ratio** `total_bwd_bytes / max(total_fwd_bytes, 1.0)`, clipped to `[0.0, 1000.0]`. **Warning:** CIC-IDS2017 `Down/Up Ratio` represents an integer packet ratio; training ETL pipelines must recompute the true byte ratio from backward and forward byte totals.

---

## 2. Canonical Feature Table (28 Ordered Features)

Feature order is **strictly significant** (`CANONICAL_FEATURE_NAMES` in `detection/schema.py`).

| # | Feature Name | Type | Unit | Valid Physical Range | Extraction Scope | Description & Edge Case Semantics |
|---|---|---|---|---|---|---|
| 1 | `flow_duration_ms` | `float64` | ms | `[0.0, 86400000.0]` | Flow (Aggregation) | Elapsed time between first and last packet in flow (up to 24h). `0.0` for single-packet flows. |
| 2 | `total_fwd_packets` | `float64` | count | `[0.0, 1e9]` | Flow (Aggregation) | Packets sent from initiator (`src -> dst`). |
| 3 | `total_bwd_packets` | `float64` | count | `[0.0, 1e9]` | Flow (Aggregation) | Packets sent from responder (`dst -> src`). `0.0` if unidirectional. |
| 4 | `total_fwd_bytes` | `float64` | bytes | `[0.0, 1e12]` | Flow (Aggregation) | Total IP-layer bytes (L3+L4+payload) in forward direction. |
| 5 | `total_bwd_bytes` | `float64` | bytes | `[0.0, 1e12]` | Flow (Aggregation) | Total IP-layer bytes (L3+L4+payload) in backward direction. |
| 6 | `flow_bytes_per_sec` | `float64` | B/s | `[0.0, 1e12]` | Flow (Aggregation) | `(total_fwd_bytes + total_bwd_bytes) / max(flow_duration_ms / 1000.0, 1e-3)`. |
| 7 | `flow_packets_per_sec` | `float64` | pkt/s | `[0.0, 1e9]` | Flow (Aggregation) | `(total_fwd_packets + total_bwd_packets) / max(flow_duration_ms / 1000.0, 1e-3)`. |
| 8 | `fwd_packet_len_mean` | `float64` | bytes | `[0.0, 65535.0]` | Flow (Aggregation) | Mean IP-layer packet length in forward direction. `0.0` if `total_fwd_packets == 0`. |
| 9 | `fwd_packet_len_std` | `float64` | bytes | `[0.0, 65535.0]` | Flow (Aggregation) | Population std dev (`ddof=0`) of forward packet length. `0.0` if `< 2` packets. |
| 10 | `bwd_packet_len_mean` | `float64` | bytes | `[0.0, 65535.0]` | Flow (Aggregation) | Mean IP-layer packet length in backward direction. `0.0` if `total_bwd_packets == 0`. |
| 11 | `bwd_packet_len_std` | `float64` | bytes | `[0.0, 65535.0]` | Flow (Aggregation) | Population std dev (`ddof=0`) of backward packet length. `0.0` if `< 2` packets. |
| 12 | `packet_len_min` | `float64` | bytes | `[0.0, 65535.0]` | Flow (Aggregation) | Minimum IP-layer packet length observed across all packets in the flow. |
| 13 | `packet_len_max` | `float64` | bytes | `[0.0, 65535.0]` | Flow (Aggregation) | Maximum IP-layer packet length observed in flow. Clamped if TSO/GSO virtual frames exceed wire MTU. |
| 14 | `flow_iat_mean_ms` | `float64` | ms | `[0.0, 86400000.0]` | Flow (Aggregation) | Mean inter-arrival time across all packets. `0.0` if `< 2` packets. |
| 15 | `flow_iat_std_ms` | `float64` | ms | `[0.0, 86400000.0]` | Flow (Aggregation) | Population std dev (`ddof=0`) of all-packet inter-arrival times. `0.0` if `< 3` packets. |
| 16 | `fwd_iat_mean_ms` | `float64` | ms | `[0.0, 86400000.0]` | Flow (Aggregation) | Mean inter-arrival time between forward packets. `0.0` if `< 2` fwd packets. |
| 17 | `bwd_iat_mean_ms` | `float64` | ms | `[0.0, 86400000.0]` | Flow (Aggregation) | Mean inter-arrival time between backward packets. `0.0` if `< 2` bwd packets. |
| 18 | `syn_flag_ratio` | `float64` | ratio | `[0.0, 1.0]` | Flow (Header aggregation) | `syn_count / max(total_packets, 1)`. `0.0` for non-TCP. |
| 19 | `ack_flag_ratio` | `float64` | ratio | `[0.0, 1.0]` | Flow (Header aggregation) | `ack_count / max(total_packets, 1)`. `0.0` for non-TCP. |
| 20 | `fin_flag_ratio` | `float64` | ratio | `[0.0, 1.0]` | Flow (Header aggregation) | `fin_count / max(total_packets, 1)`. `0.0` for non-TCP. |
| 21 | `rst_flag_ratio` | `float64` | ratio | `[0.0, 1.0]` | Flow (Header aggregation) | `rst_count / max(total_packets, 1)`. `0.0` for non-TCP. |
| 22 | `psh_flag_ratio` | `float64` | ratio | `[0.0, 1.0]` | Flow (Header aggregation) | `psh_count / max(total_packets, 1)`. `0.0` for non-TCP. |
| 23 | `down_up_ratio` | `float64` | ratio | `[0.0, 1000.0]` | Flow (Aggregation) | `total_bwd_bytes / max(total_fwd_bytes, 1.0)`, clipped to `[0.0, 1000.0]`. |
| 24 | `dst_port_bucket` | `float64` | enum | `{0.0, 1.0, 2.0}` | Packet / Header | `0.0`: well-known (`0-1023`), `1.0`: registered (`1024-49151`), `2.0`: ephemeral (`49152-65535`). |
| 25 | `is_tcp` | `float64` | binary | `{0.0, 1.0}` | Packet / Header | `1.0` if L4 protocol is TCP, else `0.0`. |
| 26 | `is_udp` | `float64` | binary | `{0.0, 1.0}` | Packet / Header | `1.0` if L4 protocol is UDP, else `0.0`. |
| 27 | `is_icmp` | `float64` | binary | `{0.0, 1.0}` | Packet / Header | `1.0` if L4 protocol is ICMP/ICMPv6, else `0.0`. |
| 28 | `src_unique_dst_ports_window` | `float64` | count | `[1.0, 65535.0]` | **Cross-Flow Window (60s)** | Distinct destination ports contacted by `src_ip` within rolling 60s window. |

---

## 3. Extraction Context & Live vs Training Datasets

### 3.1 Live Traffic Extraction
- **Header-Only Extraction (Features 24–27):** Extracted directly from initial packet L3/L4 headers.
- **Single-Flow Aggregations (Features 1–23):** Assembled inside Vivek's flow table (`RawNetworkFlow`). Kept in memory until flow expiration or TCP teardown (`FIN/RST`), then emitted as a flow record.
- **Cross-Flow Rolling Window (Feature 28):** Maintained statefully per `src_ip` using a time-sliding hash ring or counter table spanning the last 60 seconds of traffic.

### 3.2 Dataset Parity & The Feature 28 Training Skew Limitation
- **The Issue:** Public offline datasets like CIC-IDS2017 and UNSW-NB15 provide pre-computed tabular flow records. Many standard CSV splits strip out raw IP addresses or omit full timestamps, preventing reconstruction of rolling cross-flow windows.
- **Defensible Solution & Protocol Standard:**
  1. **Primary (PCAP Replay):** When training datasets are available as PCAPs, training records must be generated using Vivek's/Divy's feature extraction pipeline with a 60-second sliding window to guarantee identical feature semantics.
  2. **Fallback Imputation for Tabular CSVs:** If only pre-aggregated CSVs are available without timestamped `src_ip` tracking, training pipelines must impute `src_unique_dst_ports_window = 1.0` for all non-scanning flows and set it to the empirical scan distribution (e.g., from `flow_packets_per_sec` or port-scan subset distributions) for scan classes. Models trained this way must explicitly flag that Feature 28 is imputed.

---

## 4. Canonical Attack Taxonomy (`AttackCategory`)

Multiclass models (`rf_multiclass`, `xgb_multiclass`) predict calibrated probabilities over the following fixed label space:

| Class ID | Label | Description |
|---|---|---|
| `0` | `NORMAL` | Benign everyday network traffic (web browsing, DNS, video, updates, SSH). |
| `1` | `DOS_DDOS` | Volumetric floods, SYN floods, slowloris, high-rate resource exhaustion. |
| `2` | `PORT_SCAN` | Horizontal/vertical port probing, stealth scans, high `src_unique_dst_ports_window`. |
| `3` | `BRUTE_FORCE` | Repeated authentication attempts (SSH/RDP/FTP/HTTP login bursts). |
| `4` | `BOTNET` | Periodic C2 beaconing, low-jitter automated callbacks, DGA/bot traffic. |
| `5` | `WEB_ATTACK` | Application-layer HTTP/HTTPS attack payloads (SQLi, XSS, path traversal). |

*Note:* If the decision engine detects a confirmed malicious flow (`MALICIOUS`) whose top multiclass probability is below `category_min_confidence`, `attack_category` is reported as `UNKNOWN_ATTACK` rather than forcing a low-confidence label.

---

## 5. Schema Hash & Drift Protection

Every saved model bundle stores:
- `schema_version = "2.0.0"`
- `schema_hash` (SHA-256 of the ordered `CANONICAL_FEATURE_NAMES` tuple)

`ModelManager` and `DetectionEngine` validate `schema_version` and `schema_hash` before running inference, raising a clear `SchemaValidationError` if Divy's preprocessor emits a mismatched feature vector.
