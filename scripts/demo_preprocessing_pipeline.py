"""End-to-end synthetic demonstration of RawNetworkFlow -> ProcessedFlowBatch -> DetectionEngine.

Uses clearly labelled synthetic fixtures ONLY (not real-world network captures).
"""

from __future__ import annotations

import json
import sys
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from data_pipeline.config import PreprocessingConfig
from data_pipeline.preprocessing import FlowPreprocessor
from data_pipeline._schema_bridge import (
    CANONICAL_SCHEMA_HASH,
    PreprocessorProtocol,
    RawNetworkFlow,
    SCHEMA_VERSION,
    validate_feature_matrix,
)


def _make_sample_raw_flows(count: int) -> list[RawNetworkFlow]:
    flows: list[RawNetworkFlow] = []
    now = datetime.now(timezone.utc)
    for i in range(count):
        is_scan = (i % 10 == 0)
        flows.append(
            RawNetworkFlow(
                flow_id=f"synth-flow-{i}",
                timestamp_utc=now,
                src_ip="10.0.0.15" if is_scan else "192.168.1.25",
                dst_ip="192.168.1.100",
                src_port=40000 + (i % 1000),
                dst_port=22 + (i % 200) if is_scan else 443,
                protocol="TCP",
                interface_name="eth0",
                flow_duration_ms=12.0 if is_scan else 450.0,
                total_fwd_packets=2 if is_scan else 10,
                total_bwd_packets=1 if is_scan else 12,
                total_fwd_bytes=120 if is_scan else 1800,
                total_bwd_bytes=60 if is_scan else 6400,
                fwd_pkt_len_mean=60.0 if is_scan else 180.0,
                fwd_pkt_len_std=0.0 if is_scan else 35.0,
                bwd_pkt_len_mean=60.0 if is_scan else 533.33,
                bwd_pkt_len_std=0.0 if is_scan else 120.0,
                pkt_len_min=60.0 if is_scan else 64.0,
                pkt_len_max=60.0 if is_scan else 1420.0,
                flow_iat_mean_ms=6.0 if is_scan else 21.4,
                flow_iat_std_ms=0.0 if is_scan else 8.2,
                fwd_iat_mean_ms=12.0 if is_scan else 50.0,
                bwd_iat_mean_ms=0.0 if is_scan else 40.9,
                syn_count=2 if is_scan else 1,
                ack_count=1 if is_scan else 20,
                fin_count=0 if is_scan else 2,
                rst_count=1 if is_scan else 0,
                psh_count=0 if is_scan else 6,
                src_unique_dst_ports_window=80 if is_scan else 2,
            )
        )
    return flows


def main() -> None:
    sample_count = 1000
    raw_flows = _make_sample_raw_flows(sample_count)
    preprocessor = FlowPreprocessor(
        config=PreprocessingConfig(
            missing_policy="reject",
            inf_policy="reject",
            bound_violation_policy="reject",
            scaling_strategy="none",
        )
    )
    assert isinstance(preprocessor, PreprocessorProtocol)

    tracemalloc.start()
    t0 = time.perf_counter()
    batch = preprocessor.transform(raw_flows)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    validated = validate_feature_matrix(batch.features, check_bounds=True)

    output = {
        "note": "SYNTHETIC FIXTURE DEMO ONLY — not real network traffic.",
        "protocol_compliant": isinstance(preprocessor, PreprocessorProtocol),
        "schema_version": batch.schema_version,
        "schema_hash_matches": batch.schema_hash == CANONICAL_SCHEMA_HASH,
        "schema_version_matches": batch.schema_version == SCHEMA_VERSION,
        "input_flows": sample_count,
        "output_flows": len(batch.records),
        "matrix_shape": list(validated.shape),
        "elapsed_ms": round(elapsed_ms, 3),
        "flows_per_sec": round(sample_count / max(elapsed_ms / 1000.0, 1e-6), 1),
        "peak_memory_kb": round(peak_bytes / 1024.0, 2),
        "batch_report": preprocessor.last_batch_report.to_dict() if preprocessor.last_batch_report else None,
    }
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
