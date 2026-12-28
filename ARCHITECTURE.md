# NetSentinel AI 2.0 Architecture

## Overview

NetSentinel AI 2.0 is a passive, local-first Network Intrusion Detection System (NIDS) designed for **Endpoint NIDS** and **Network Sensor NIDS (SPAN / mirror / TAP)** deployments across Windows, Linux, and macOS. It performs zero active network scanning, probing, packet injection, or autonomous blocking.

## End-to-End Runtime Pipeline

```
Passive NIC / SPAN / TAP (PlatformAdapter: Windows Npcap, Linux AF_PACKET/libpcap, macOS BPF)
        |
        v  ParsedPacket (L3 IP length, 802.1Q VLAN stripped, RSC >1514B detection)
NetworkCollector (agent/network_collector.py)
        |  Bounded packet queue + FlowAggregator + 60s WindowAggregator
        v  RawNetworkFlow (l3_ip_total bytes, canonical 28-feature contract)
FlowPreprocessor & FeatureEngineer (data_pipeline/)
        |  Strict physical bounds + NaN/Inf rejection (Schema 2.0.0)
        v  ProcessedFlowBatch + FlowMetadata
Device Identity & LocalBaselineTracker (detection/local_baseline.py)
        |  4-tier identity classification (VERIFIED, MAC_DERIVED, INTERFACE_FALLBACK, UNVERIFIED)
        |  Per-scope Welford online baselines (NORMAL-only updates; warm-up separation)
        v
AdaptiveModelSelector & ModelManager (detection/model_selection.py, detection/model_manager.py)
        |  Deterministic, sticky per-session bundle selection + SHA-256 verification
        |  Safe local-baseline-only fallback if no compatible bundle is available
        v
DetectionEngine + SessionContextTracker + DecisionEngine (detection/)
        |  5-model suite: RF Binary, XGB Binary, RF Multiclass, XGB Multiclass, Isolation Forest
        |  + Class-conditional Mahalanobis OOD + SHAP explainability (flagged_only default)
        |  + Bounded 5-tuple TCP teardown session correlation + safety guards
        v  DetectionResult (NORMAL, MALICIOUS, UNUSUAL_BEHAVIOUR, UNKNOWN_OOD, UNCERTAIN_REVIEW)
NetSentinelPipeline + AlertDeduplicator + SQLiteIncidentStore (detection/pipeline.py, detection/alert_store.py)
        |  WAL-mode SQLite persistence + overflow archival + explicit queue drop / degradation telemetry
        v
DashboardDataService + Streamlit SOC Dashboard (dashboard/)
           LIVE (real collector/pipeline) strictly separated from DEMO (fixtures)
```

## Core Subsystems

1. **Cross-Platform Passive Capture (`agent/platform_adapter.py`, `agent/network_collector.py`)**
   - Normalizes raw packets across Windows, Linux, and macOS using Scapy/libpcap/Npcap/BPF.
   - Extracts L3 IP total byte lengths (`l3_ip_total`) to enforce exact live/training feature parity and strips IEEE 802.1Q VLAN headers safely.
   - Tracks packet coalescing indicators (`ip_len > 1514` on non-loopback interfaces) caused by OS Receive Segment Coalescing (RSC) / LRO so downstream OOD gates surface advisory context rather than silently misclassifying large coalesced TLS bursts.

2. **Canonical Feature Schema & Parity (`detection/schema.py`, `data_pipeline/feature_engineering.py`)**
   - Schema version `2.0.0` (hash `6a7f1cf1b36fcd0e15ce015dc42cecc20cc5b86bb70cddbb05b63e44d3d3a70a`), 28 ordered flow features, and `src_unique_dst_ports_window` computed over genuine 60-second rolling source windows.
   - Six taxonomy labels: `NORMAL`, `DOS_DDOS`, `PORT_SCAN`, `BRUTE_FORCE`, `BOTNET`, `WEB_ATTACK`.

3. **Device Identity & Baseline Isolation (`detection/local_baseline.py`)**
   - Separates verified ownership (`configured_device_id`, `verified_dhcp_alias`) from passive MAC observations (`mac_derived`, `mac_randomized_warning`), interface fallbacks, and unverified midstream flows.
   - Maintains isolated per-scope Welford running mean/variance profiles persisted in SQLite. Only verified `NORMAL`, non-teardown flows update a device's learned baseline.

4. **Adaptive Model Selection (`detection/model_selection.py`)**
   - Evaluates candidate bundles on artifact presence, SHA-256 checksums, `2.0.0` schema hash, `l3_ip_total` parity, calibration status across all 4 supervised estimators, validation provenance, deployment mode (`endpoint` vs `network_sensor`), and available RAM (`min_available_ram_for_ml_mb`).
   - Supports deterministic `adaptive`, `manual_override`, and `baseline_only` modes without per-flow switching.

5. **5-Gate Decision Fusion & Teardown Safety (`detection/decision_engine.py`, `detection/detection_engine.py`, `detection/session_context.py`)**
   - Gates evaluate: (1) `EXTREME_OOD_OVERRIDE`, (2) `SUPERVISED_MALICIOUS_CONSENSUS` (subject to `uncalibrated_estimator_guard` and `ood_override_min_binary_prob`), (3) `UNCERTAIN_OR_DISAGREEMENT_GATE`, (4) `OOD_TRAFFIC_GATE` / local drift / Isolation Forest, and (5) `NORMAL_TRAFFIC_GATE`.
   - `SessionContextTracker` correlates late 1–2 packet FIN/RST/ACK fragments to closed bidirectional 5-tuple sessions while enforcing `TEARDOWN_ESCALATION_GUARD` so ambiguous or low-confidence parent sessions never escalate teardown stubs into `MALICIOUS`.

6. **Reliability & Persistence (`detection/pipeline.py`, `detection/alert_store.py`)**
   - Bounded background queues prevent unbounded memory growth under burst load and expose explicit dropped batch/flow counters plus `degraded_monitoring` flags until acknowledged after recovery.
   - SQLite WAL storage degrades gracefully on corrupt or unwritable storage without crashing capture threads.
