"""Benchmark inference latency, throughput, bundle size, and peak RAM for a saved ModelManager bundle."""

from __future__ import annotations

import argparse
import json
import sys
import time
import tracemalloc
from pathlib import Path

import numpy as np

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from detection.contracts import BaselineAssessment
from detection.decision_engine import DecisionEngine
from detection.model_manager import ModelManager


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Benchmark model inference and DecisionEngine throughput (separate from live packet capture)."
    )
    parser.add_argument("bundle_dir", help="Path to saved ModelManager bundle directory.")
    parser.add_argument("data_npz", help="Path to .npz file containing canonical X matrix.")
    parser.add_argument("--batch-sizes", default="1,32,128,512,1024", help="Comma-separated batch sizes.")
    parser.add_argument("--repeats", type=int, default=5, help="Timing repeats per batch size.")
    parser.add_argument("--output-json", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    bundle_path = Path(args.bundle_dir)

    t0 = time.perf_counter()
    manager = ModelManager.load_bundle(bundle_path, verify_checksums=True)
    load_time_ms = (time.perf_counter() - t0) * 1000.0

    with np.load(args.data_npz, allow_pickle=False) as archive:
        X_all = np.asarray(archive["X"], dtype=np.float64)

    batch_sizes = [int(x.strip()) for x in args.batch_sizes.split(",") if x.strip()]
    engine = DecisionEngine(policy=manager.decision_policy)
    baseline = BaselineAssessment(
        host_scope="bench",
        baseline_status="WARMING_UP",
        observed_flows=0,
        warmup_required_flows=200,
    )

    artifact_sizes = {
        f: int((bundle_path / f).stat().st_size)
        for f in list(ModelManager.ARTIFACT_FILES) + ["manifest.json"]
        if (bundle_path / f).is_file()
    }

    # Warm-up inference
    _ = manager.predict_raw(X_all[: min(16, len(X_all))], check_bounds=False)

    results = []
    for bs in batch_sizes:
        if bs > len(X_all):
            continue
        X_batch = X_all[:bs]
        model_times = []
        decision_times = []
        peak_bytes = 0

        for _ in range(args.repeats):
            tracemalloc.start()
            tm0 = time.perf_counter()
            preds = manager.predict_raw(X_batch, check_bounds=False)
            tm1 = time.perf_counter()
            for i in range(bs):
                engine.evaluate_flow(
                    rf_binary_prob=float(preds.rf_binary_prob[i]),
                    xgb_binary_prob=float(preds.xgb_binary_prob[i]),
                    rf_multiclass_probs=preds.rf_multiclass_probs[i],
                    xgb_multiclass_probs=preds.xgb_multiclass_probs[i],
                    isolation_forest_score=float(preds.isolation_forest_score[i]),
                    ood_distance=float(preds.ood_distance[i]),
                    ood_out_of_range_ratio=float(preds.ood_out_of_range_ratio[i]),
                    baseline_assessment=baseline,
                )
            td1 = time.perf_counter()
            _, pk = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            model_times.append((tm1 - tm0) * 1000.0)
            decision_times.append((td1 - tm1) * 1000.0)
            peak_bytes = max(peak_bytes, pk)

        med_model_ms = float(np.median(model_times))
        med_dec_ms = float(np.median(decision_times))
        med_total_ms = med_model_ms + med_dec_ms
        results.append(
            {
                "batch_size": bs,
                "model_inference_median_ms": round(med_model_ms, 3),
                "decision_engine_median_ms": round(med_dec_ms, 3),
                "total_median_ms": round(med_total_ms, 3),
                "model_latency_per_flow_ms": round(med_model_ms / bs, 4),
                "total_throughput_flows_per_sec": round(bs / max(med_total_ms / 1000.0, 1e-9), 1),
                "peak_python_memory_kb": round(peak_bytes / 1024.0, 1),
            }
        )

    payload = {
        "bundle_dir": str(bundle_path),
        "bundle_version": manager.bundle_version,
        "load_time_ms": round(load_time_ms, 2),
        "total_core_bundle_mb": round(sum(artifact_sizes.values()) / (1024.0 * 1024.0), 4),
        "artifact_sizes_bytes": artifact_sizes,
        "benchmarks": results,
        "note": (
            "Measures offline canonical-matrix model inference + DecisionEngine CPU routing ONLY. "
            "Excludes live packet capture (Scapy/OS), flow aggregation, and SHAP explanation latency."
        ),
    }

    rendered = json.dumps(payload, indent=2)
    if args.output_json:
        out_path = Path(args.output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(f"Wrote benchmark report to {out_path}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
