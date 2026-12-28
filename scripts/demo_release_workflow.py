"""Deterministic release demonstration workflow for NetSentinel AI 2.0.

Exercises an isolated temporary SQLite workspace (never mutating user `data/`
databases):
1. Checks host capture environment and ModelSelectionPolicy discovery.
2. Falls back cleanly to a local synthetic L3 bundle when external models root
   is not supplied (clearly marked as synthetic demonstration data).
3. Processes benign traffic, extreme OOD/RSC flows, and correlated attack +
   reverse TCP teardown pairs through `NetSentinelPipeline`.
4. Verifies `DashboardDataService` snapshots, SQLite persistence across restart,
   and clean shutdown.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sys
import tempfile

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from agent.platform_adapter import PlatformAdapter
from dashboard.models import DashboardMode
from dashboard.service import DashboardDataService
from detection.contracts import ModelValidationMetrics, RawNetworkFlow
from detection.local_baseline import LocalBaselineTracker
from detection.model_manager import ModelManager, TrainingConfig
from detection.model_selection import ModelSelectionPolicy
from detection.pipeline import NetSentinelPipeline
from detection.schema import CANONICAL_BYTE_SEMANTICS, build_canonical_feature_definition, validate_feature_dataframe
from tests.helpers.synthetic_data import generate_synthetic_flows


def _prepare_demo_models_root(models_dir: Path) -> Path:
    df, y = generate_synthetic_flows(n_per_class=45, seed=17)
    X = validate_feature_dataframe(df)
    mgr = ModelManager.fit_from_canonical(
        X,
        y,
        bundle_version="2.0.0-demo-fixture-l3",
        config=TrainingConfig(random_state=17, n_estimators_rf=25, n_estimators_xgb=25, calibration_cv=3),
    )
    mgr.byte_semantics = CANONICAL_BYTE_SEMANTICS
    mgr.feature_definition = build_canonical_feature_definition(
        byte_semantics=CANONICAL_BYTE_SEMANTICS,
        feature_source="synthetic_demo_workflow",
    )
    mgr.training_provenance["dataset_source"] = "synthetic_release_demo_fixture"
    mgr.validation_metrics = {
        "xgb_binary": ModelValidationMetrics(
            model_name="xgb_binary",
            pr_auc=0.99,
            roc_auc=0.99,
            f1_macro=0.98,
            brier_score=0.01,
            expected_calibration_error=0.02,
            notes="Synthetic demo fixture metrics for offline workflow verification only.",
        )
    }
    out_dir = models_dir / "demo_l3_bundle"
    mgr.save_bundle(out_dir)
    return models_dir


def run_demo(*, models_root: str | Path | None = None, deployment_mode: str = "endpoint") -> dict:
    adapter = PlatformAdapter()
    env_check = adapter.check_capture_environment(deployment_mode=deployment_mode)  # type: ignore[arg-type]

    with tempfile.TemporaryDirectory() as tmp:
        tp = Path(tmp)
        resolved_models = Path(models_root) if models_root else _prepare_demo_models_root(tp / "models")
        base_db = tp / "demo_baseline.db"
        inc_db = tp / "demo_incidents.db"

        bt = LocalBaselineTracker(db_path=base_db, min_warmup_flows=10)
        pipe = NetSentinelPipeline(
            baseline_tracker=bt,
            model_search_roots=[resolved_models],
            auto_discover_models=True,
            selection_policy=ModelSelectionPolicy(deployment_mode=deployment_mode),  # type: ignore[arg-type]
            deployment_mode=deployment_mode,  # type: ignore[arg-type]
            incident_db_path=inc_db,
            explain_mode="none",
        )
        t0 = datetime.now(timezone.utc)
        flows = [
            RawNetworkFlow(
                flow_id="demo-normal-1",
                timestamp_utc=t0,
                src_ip="192.168.10.25",
                dst_ip="93.184.216.34",
                src_port=52010,
                dst_port=443,
                protocol="TCP",
                interface_name="demo0",
                src_mac="02:aa:bb:cc:dd:01",
                identity_status="mac_derived",
                flow_duration_ms=1995.0,
                total_fwd_packets=26,
                total_bwd_packets=21,
                total_fwd_bytes=5782,
                total_bwd_bytes=11153,
                fwd_pkt_len_mean=222.4,
                fwd_pkt_len_std=31.3,
                bwd_pkt_len_mean=531.1,
                bwd_pkt_len_std=29.3,
                pkt_len_min=76.7,
                pkt_len_max=696.7,
                flow_iat_mean_ms=42.5,
                flow_iat_std_ms=14.8,
                fwd_iat_mean_ms=76.7,
                bwd_iat_mean_ms=95.0,
                syn_count=4,
                ack_count=43,
                fin_count=2,
                psh_count=18,
                src_unique_dst_ports_window=1,
            ),
            RawNetworkFlow(
                flow_id="demo-ood-rsc-2",
                timestamp_utc=t0 + timedelta(seconds=1),
                src_ip="192.168.10.25",
                dst_ip="198.51.100.44",
                src_port=52011,
                dst_port=443,
                protocol="TCP",
                interface_name="demo0",
                src_mac="02:aa:bb:cc:dd:01",
                identity_status="mac_derived",
                flow_duration_ms=12000.0,
                total_fwd_packets=18,
                total_bwd_packets=120,
                total_fwd_bytes=2800,
                total_bwd_bytes=420000,
                pkt_len_min=64.0,
                pkt_len_max=8760.0,
                syn_count=2,
                ack_count=135,
                psh_count=90,
                src_unique_dst_ports_window=1,
            ),
            RawNetworkFlow(
                flow_id="demo-unpaired-rst-3",
                timestamp_utc=t0 + timedelta(seconds=2),
                src_ip="198.51.100.44",
                dst_ip="192.168.10.25",
                src_port=443,
                dst_port=59999,
                protocol="TCP",
                interface_name="demo0",
                identity_status="unverified_midstream",
                flow_duration_ms=0.0,
                total_fwd_packets=1,
                total_bwd_packets=0,
                total_fwd_bytes=40,
                total_bwd_bytes=0,
                ack_count=1,
                rst_count=1,
                pkt_len_min=40.0,
                pkt_len_max=40.0,
                src_unique_dst_ports_window=1,
            ),
        ]

        out = pipe.process_flows(flows, update_baseline=True)
        svc = DashboardDataService(mode=DashboardMode.LIVE, pipeline=pipe, auto_start_capture=False)
        svc.attach_pipeline(pipe)
        state = svc.get_state()
        snap = state.snapshot
        assert snap is not None
        pipe.shutdown()
        bt.close()

        # Reopen SQLite DBs cleanly to verify incident & baseline restart persistence
        bt_re = LocalBaselineTracker(db_path=base_db, min_warmup_flows=10)
        pipe_re = NetSentinelPipeline(
            baseline_tracker=bt_re,
            model_search_roots=[resolved_models],
            auto_discover_models=True,
            incident_db_path=inc_db,
            explain_mode="none",
        )
        snap_re = pipe_re.get_dashboard_snapshot()
        summary = {
            "os_name": env_check.get("os_name"),
            "deployment_mode": deployment_mode,
            "passive_only": snap.passive_only,
            "ml_available": snap.ml_available,
            "selected_model": (snap.pipeline_health.get("model_selection") or {}).get("selected_profile_id"),
            "bundle_version": snap.model_evidence_summary.bundle_version if snap.model_evidence_summary else None,
            "verdicts": [
                {
                    "flow_id": r.flow_id,
                    "verdict": r.verdict.value,
                    "gates": r.decision_breakdown.triggered_gates,
                    "guidance": r.decision_breakdown.investigation_guidance,
                }
                for r in (out.report.results if out.report else [])
            ],
            "devices_tracked": len(snap.device_inventory),
            "incidents_persisted_before_restart": len(snap.incident_history),
            "incidents_retained_after_restart": len(snap_re.incident_history),
            "devices_retained_after_restart": len(snap_re.device_inventory),
        }
        pipe_re.shutdown()
        bt_re.close()
        return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run isolated offline NetSentinel AI 2.0 release workflow demo.")
    parser.add_argument("--models-root", default=os.environ.get("NETSENTINEL_MODELS_ROOT"), help="Optional external models root.")
    parser.add_argument("--deployment-mode", choices=("endpoint", "network_sensor"), default="endpoint")
    args = parser.parse_args(argv)
    print(json.dumps(run_demo(models_root=args.models_root, deployment_mode=args.deployment_mode), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
