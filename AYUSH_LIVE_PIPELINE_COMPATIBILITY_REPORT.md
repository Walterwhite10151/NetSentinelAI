# NETSENTINEL AI 2.0 — Live Pipeline Compatibility Report (Collector → Preprocessor → Model)

**Author:** Ayush (Member 4: ML Training, Evaluation, Calibration & Integration Support)  
**Date:** 2026-12-23  
**Git Branch:** `feature/ayush-model-training`  
**Modules Audited:** `agent/platform_adapter.py`, `agent/network_collector.py`, `agent/window_aggregator.py`, `agent/flow_aggregator.py`, `data_pipeline/feature_engineering.py`, `data_pipeline/preprocessing.py`, `detection/model_manager.py`

---

## 1. Component Compatibility Matrix

| Component | Expected Input | Actual Output | Compatible? | Verification Status |
|---|---|---|---|---|
| **Flow Collector** (`agent/network_collector.py`) | Live OS packets via `CaptureBackend` (`ScapyCaptureBackend` or mock) | `list[RawNetworkFlow]` (`CollectorProtocol`) | **Yes** | **PARTIALLY VERIFIED** *(Mock backend verified; live wire capture `NOT VERIFIED` — `scapy` absent)* |
| **Flow Aggregator** (`agent/flow_aggregator.py`) | `ParsedPacket` events | Bidirectional `RawNetworkFlow` (O(1) Welford stats, `ddof=0`, 60s `WindowAggregator`) | **Yes** | **VERIFIED** *(Synthetic `ParsedPacket` E2E)* |
| **Preprocessor** (`data_pipeline/preprocessing.py`) | `Sequence[RawNetworkFlow]` | `ProcessedFlowBatch` (`28` finite `float64` features, `schema_version="2.0.0"`, `CANONICAL_SCHEMA_HASH`) | **Yes** | **VERIFIED** |
| **Model (`candidate_003`)** (`detection/model_manager.py`) | `28` canonical features (`(N, 28)` `float64`) | `RawModelPredictions` + `DecisionEngine` `DetectionResult` | **Yes (Schema) / Skew Caveat (Bytes)** | **PARTIALLY VERIFIED** *(Schema/E2E verified; live `l3_ip_total` vs CSV `l4_payload_only` parity `NOT VERIFIED`)* |

---

## 2. Byte Semantics Discrepancy (`l4_payload_only` vs `l3_ip_total`)

- **Live Collector (`agent/platform_adapter.py` lines 217–238):** `ip_len` measures **IP-layer total length (`L3 IP header + L4 transport header + L4 payload`)**, excluding L2 Ethernet framing, clamped to `[0, 65535]`.
- **CIC-IDS2017 Training CSV (`TrafficLabelling`):** `Total Length of Fwd/Bwd Packets` and packet-length columns measure **L4 payload bytes only** (`byte_semantics = "l4_payload_only"`). On Friday DDoS, `2.23%` of flows had `0` payload bytes in both directions.
- **Affected Canonical Features (8 / 28):**
  1. `total_fwd_bytes`
  2. `total_bwd_bytes`
  3. `flow_bytes_per_sec`
  4. `fwd_packet_len_mean`
  5. `bwd_packet_len_mean`
  6. `packet_len_min`
  7. `packet_len_max`
  8. `down_up_ratio` (`total_bwd_bytes / max(total_fwd_bytes, 1.0)`)
- **Impact:** Live flows carry a systematic `+28` to `+60+` bytes/packet offset relative to CIC-IDS2017 CSV training data. **PCAP replay (`extract_raw_flows_from_pcap()`) and live wire capture remain `NOT VERIFIED`** until `scapy` is installed and tested on real `.pcap` traffic.

---

## 3. Feature 28 (`src_unique_dst_ports_window`) Preservation Audit

- **`agent/window_aggregator.py` (`WindowAggregator`):** Tracks distinct `dst_port`s per `src_ip` over a rolling `60.0s` window (`max_tracked_sources=10_000`, `max_ports_per_source=65_535`).
- **`agent/flow_aggregator.py` (lines 289–292):** Updates `WindowAggregator` **only on forward initiator `TCP`/`UDP` packets** and stores `max_unique_dst_ports` (`>= 1`) into `RawNetworkFlow.src_unique_dst_ports_window`.
- **`data_pipeline/preprocessing.py` + `feature_engineering.py`:** `raw_flow_to_canonical_dict()` passes `float(flow.src_unique_dst_ports_window)` directly into column 28 without alteration or fabrication.
- **Verdict:** Feature 28 is **preserved end-to-end** in the live collector → preprocessor → model path (`VERIFIED` on synthetic packets; `NOT VERIFIED` on live wire).

---

## 4. End-to-End Synthetic Pipeline Verification (`candidate_003`)

Executed `ParsedPacket` (TCP dual-FIN HTTPS + 2 UDP DNS flows) → `FlowAggregator` → `RawNetworkFlow` → `FlowPreprocessor` (`prepared/cic2017_v1/preprocessor_bundle.json`) → `ProcessedFlowBatch` → `DetectionEngine.analyze_batch()` with `candidate_003` + `LocalBaselineTracker(":memory:")`:
- **Result:** `3` flows processed cleanly (`2 NORMAL` with `LOG_ONLY`, `1 UNKNOWN_OOD` with `ANALYST_REVIEW` and `ShapExplanation`), exact `CANONICAL_SCHEMA_HASH` preserved, and empty-batch contract (`FlowPreprocessor.transform([])` → `0` rows; `DetectionEngine.analyze_batch()` raises `SchemaValidationError`) verified.
