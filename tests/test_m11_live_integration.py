"""M11 integration tests: SQLite incident persistence, corruption resilience,
model profile selection, Streamlit 6-page AppTest rendering, and launcher preflight.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from streamlit.testing.v1 import AppTest

from dashboard.models import DashboardMode
from dashboard.service import DashboardDataService
from detection.contracts import RawNetworkFlow
from detection.local_baseline import LocalBaselineTracker
from detection.model_manager import ModelManager
from detection.pipeline import NetSentinelPipeline
from scripts.start_netsentinel import run_preflight_checks
from tests.helpers.synthetic_data import generate_synthetic_flows


def _attack_flow(fid: str, ts: datetime, *, src_ip: str = "10.9.9.9", dst_port: int = 22) -> RawNetworkFlow:
    df, y = generate_synthetic_flows(n_per_class=10, seed=42)
    r = df[y == "BRUTE_FORCE"].iloc[0]
    return RawNetworkFlow(
        flow_id=fid,
        timestamp_utc=ts,
        src_ip=src_ip,
        dst_ip="192.168.10.20",
        src_port=51234,
        dst_port=dst_port,
        protocol="TCP",
        flow_duration_ms=float(r["flow_duration_ms"]),
        total_fwd_packets=max(1, int(round(r["total_fwd_packets"]))),
        total_bwd_packets=max(0, int(round(r["total_bwd_packets"]))),
        total_fwd_bytes=max(0, int(round(r["total_fwd_bytes"]))),
        total_bwd_bytes=max(0, int(round(r["total_bwd_bytes"]))),
        fwd_pkt_len_mean=float(r["fwd_packet_len_mean"]),
        bwd_pkt_len_mean=float(r["bwd_packet_len_mean"]),
        pkt_len_min=float(r["packet_len_min"]),
        pkt_len_max=float(r["packet_len_max"]),
        syn_count=1,
        ack_count=3,
        psh_count=1,
        device_id="ssh-target-1",
        identity_status="verified_syn_no_mac",
    )


def test_m11_incident_sqlite_persistence_survives_restart(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """Deduplicated incidents and alert evidence must persist across NetSentinelPipeline restarts."""
    base_db = tmp_path / "base.db"
    inc_db = tmp_path / "incidents.db"
    bundle_dir = tmp_path / "bundle_ok"
    trained_model_manager.save_bundle(bundle_dir)
    t0 = datetime(2026, 4, 3, 10, 0, 0, tzinfo=timezone.utc)

    bt1 = LocalBaselineTracker(db_path=base_db, min_warmup_flows=20)
    pipe1 = NetSentinelPipeline(
        model_bundle_dir=bundle_dir,
        baseline_tracker=bt1,
        incident_db_path=inc_db,
        auto_discover_models=False,
    )
    out1 = pipe1.process_flows([_attack_flow("p-1", t0), _attack_flow("p-2", t0 + timedelta(seconds=5))])
    assert len(out1.snapshot.incident_history) == 1
    orig_inc = out1.snapshot.incident_history[0]
    assert orig_inc.occurrence_count == 2
    pipe1.shutdown(close_baseline=True)

    # Fresh pipeline instance reading the exact same SQLite files
    bt2 = LocalBaselineTracker(db_path=base_db, min_warmup_flows=20)
    pipe2 = NetSentinelPipeline(
        model_bundle_dir=bundle_dir,
        baseline_tracker=bt2,
        incident_db_path=inc_db,
        auto_discover_models=False,
    )
    snap2 = pipe2.get_dashboard_snapshot()
    assert len(snap2.incident_history) == 1
    restored = snap2.incident_history[0]
    assert restored.incident_id == orig_inc.incident_id
    assert restored.occurrence_count == 2
    assert restored.latest_alert.device_id == "ssh-target-1"
    assert restored.latest_alert.supervised_evidence["bundle_version"] == orig_inc.latest_alert.supervised_evidence["bundle_version"]
    assert restored.latest_alert.supervised_evidence["bundle_version"] == trained_model_manager.bundle_version
    assert restored.latest_alert.decision_breakdown.detection_origin == "direct_ml"
    pipe2.shutdown(close_baseline=True)


def test_m11_corrupted_incident_db_does_not_crash_pipeline_and_surfaces_degraded(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """Corrupted incident SQLite file must degrade visibly without crashing packet/flow processing."""
    corrupt_db = tmp_path / "corrupt_inc.db"
    corrupt_db.write_bytes(b"CORRUPT_HEADER_INVALID_SQLITE_BYTES" * 16)
    t0 = datetime(2026, 4, 3, 11, 0, 0, tzinfo=timezone.utc)

    pipe = NetSentinelPipeline(
        model_manager=trained_model_manager,
        incident_db_path=corrupt_db,
        auto_discover_models=False,
    )
    out = pipe.process_flows([_attack_flow("c-1", t0)], update_baseline=False)
    assert out.report is not None
    tel = pipe.get_queue_telemetry()
    assert tel["degraded_monitoring"] is True
    assert tel["incident_persistence"]["persistence_degraded"] is True
    assert any("Incident SQLite persistence error" in r for r in tel["degraded_reasons"])
    pipe.shutdown()


def test_m11_explicit_model_profile_selection_and_threshold_visibility(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """Operators can list and switch explicit model profiles without hidden scenario auto-switching."""
    models_root = tmp_path / "models_root"
    b_a = models_root / "candidate_a"
    b_b = models_root / "candidate_b"
    b_bad = models_root / "candidate_bad"
    trained_model_manager.save_bundle(b_a)
    trained_model_manager.save_bundle(b_b)
    b_bad.mkdir(parents=True)
    bad_m = json.loads((b_a / "manifest.json").read_text(encoding="utf-8"))
    bad_m["schema_hash"] = "0" * 64
    (b_bad / "manifest.json").write_text(json.dumps(bad_m), encoding="utf-8")

    svc = DashboardDataService(
        mode=DashboardMode.LIVE,
        baseline_db_path=tmp_path / "mb.db",
        incident_db_path=tmp_path / "mi.db",
        models_root=models_root,
        model_profile="candidate_a",
        auto_start_capture=False,
    )
    opts = svc.list_available_model_profiles()
    opt_by_id = {o.profile_id: o for o in opts}
    assert opt_by_id["candidate_a"].schema_compatible is True
    assert opt_by_id["candidate_bad"].schema_compatible is False

    st_a = svc.get_state()
    assert st_a.snapshot is not None and st_a.snapshot.ml_available is True
    assert st_a.snapshot.model_evidence_summary.decision_policy.get("attack_threshold") is not None

    st_base = svc.set_model_profile("baseline-only")
    assert st_base.snapshot is not None and st_base.snapshot.ml_available is False
    assert st_base.snapshot.model_evidence_summary.bundle_version == "unavailable-baseline-only"

    st_bad = svc.set_model_profile("candidate_bad")
    assert st_bad.snapshot is not None and st_bad.snapshot.ml_available is False
    assert any("ML unavailable" in w for w in st_bad.warnings)
    svc.shutdown()


def test_m11_streamlit_app_renders_all_six_pages_cleanly_in_demo_and_live(
    trained_model_manager: ModelManager, tmp_path: Path, monkeypatch
):
    """Render all 6 Streamlit pages in DEMO and LIVE mode via AppTest with zero unhandled UI exceptions."""
    models_root = tmp_path / "st_models"
    b_dir = models_root / "candidate_003"
    trained_model_manager.save_bundle(b_dir)

    app_file = str(Path(__file__).resolve().parent.parent / "dashboard" / "app.py")

    # 1. Verify DEMO mode pages
    at = AppTest.from_file(app_file, default_timeout=15)
    at.run()
    assert not at.exception
    for page_name in (
        "Overview",
        "Live Network Monitor",
        "Device Behaviour",
        "Threat Detection",
        "Incident History",
        "Model Insights",
    ):
        at.sidebar.radio[1].set_value(page_name).run()
        assert not at.exception, f"DEMO mode raised exception on page {page_name}: {at.exception}"

    # 2. Verify LIVE mode pages cleanly configured via env vars (baseline-only & explicit bundle)
    monkeypatch.setenv("NETSENTINEL_MODE", "LIVE")
    monkeypatch.setenv("NETSENTINEL_AUTO_CAPTURE", "0")
    monkeypatch.setenv("NETSENTINEL_MODELS_ROOT", str(models_root))
    monkeypatch.setenv("NETSENTINEL_MODEL_PROFILE", "candidate_003")
    monkeypatch.setenv("NETSENTINEL_BASELINE_DB", str(tmp_path / "st_base.db"))
    monkeypatch.setenv("NETSENTINEL_INCIDENT_DB", str(tmp_path / "st_inc.db"))

    at_live = AppTest.from_file(app_file, default_timeout=15)
    at_live.run()
    assert not at_live.exception
    for page_name in (
        "Overview",
        "Live Network Monitor",
        "Device Behaviour",
        "Threat Detection",
        "Incident History",
        "Model Insights",
    ):
        at_live.sidebar.radio[1].set_value(page_name).run()
        assert not at_live.exception, f"LIVE mode raised exception on page {page_name}: {at_live.exception}"

    # Cleanly shut down background session service if created
    if "dashboard_service" in at_live.session_state:
        at_live.session_state["dashboard_service"].shutdown()


def test_m11_launcher_preflight_checks_validates_config(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """Startup preflight check reports valid bundle, missing interface, and baseline-only cleanly."""
    models_root = tmp_path / "cli_models"
    trained_model_manager.save_bundle(models_root / "candidate_005_test")

    rep_ok = run_preflight_checks(
        mode="LIVE",
        interface=None,
        models_root=str(models_root),
        model_profile="candidate_005_test",
        baseline_db=str(tmp_path / "b.db"),
        incident_db=str(tmp_path / "i.db"),
    )
    assert rep_ok["dependencies_ok"] is True
    assert rep_ok["selected_bundle_valid"] is True
    assert rep_ok["errors"] == []

    rep_bad_iface = run_preflight_checks(
        mode="LIVE",
        interface="NoSuchNIC_ABC",
        models_root=str(models_root),
        model_profile="baseline-only",
        baseline_db=str(tmp_path / "b.db"),
        incident_db=str(tmp_path / "i.db"),
    )
    assert rep_bad_iface["selected_interface_found"] is False
    assert any("NoSuchNIC_ABC" in e for e in rep_bad_iface["errors"])


def test_m11_threat_detection_pagination_preserves_underlying_data_and_counts(
    trained_model_manager: ModelManager, tmp_path: Path, monkeypatch
):
    """Pagination must cap UI alert cards without truncating underlying alerts, counts, filters, or incidents."""
    from dashboard.pages.threat_detection import paginate_alerts

    items = list(range(25))
    slice1, p1, tp1, s1, e1 = paginate_alerts(items, page=1, page_size=10)
    assert slice1 == list(range(10))
    assert (p1, tp1, s1, e1) == (1, 3, 1, 10)

    slice3, p3, tp3, s3, e3 = paginate_alerts(items, page=99, page_size=10)
    assert slice3 == list(range(20, 25))
    assert (p3, tp3, s3, e3) == (3, 3, 21, 25)
    assert len(items) == 25

    empty_slice, pe, tpe, se, ee = paginate_alerts([], page=2, page_size=10)
    assert empty_slice == []
    assert (pe, tpe, se, ee) == (1, 1, 0, 0)

    # Generate > 10 real pipeline alerts and verify full counts & filtering remain intact in Streamlit UI
    base_db = tmp_path / "pag_base.db"
    inc_db = tmp_path / "pag_inc.db"
    bundle_dir = tmp_path / "pag_bundle"
    trained_model_manager.save_bundle(bundle_dir)
    t0 = datetime(2026, 4, 3, 12, 0, 0, tzinfo=timezone.utc)

    pipe = NetSentinelPipeline(
        model_bundle_dir=bundle_dir,
        baseline_tracker=LocalBaselineTracker(db_path=base_db, min_warmup_flows=20),
        incident_db_path=inc_db,
        auto_discover_models=False,
    )
    flows = [
        _attack_flow(
            f"pag-{idx}",
            t0 + timedelta(seconds=idx),
            src_ip=f"10.9.9.{1 + idx}",
            dst_port=2200 + idx,
        )
        for idx in range(15)
    ]
    out = pipe.process_flows(flows)
    assert len(out.snapshot.active_alerts) == 15
    assert len(out.snapshot.incident_history) == 15
    pipe.shutdown(close_baseline=True)

    monkeypatch.setenv("NETSENTINEL_MODE", "LIVE")
    monkeypatch.setenv("NETSENTINEL_AUTO_CAPTURE", "0")
    monkeypatch.setenv("NETSENTINEL_MODELS_ROOT", str(tmp_path))
    monkeypatch.setenv("NETSENTINEL_MODEL_PROFILE", "pag_bundle")
    monkeypatch.setenv("NETSENTINEL_BASELINE_DB", str(base_db))
    monkeypatch.setenv("NETSENTINEL_INCIDENT_DB", str(inc_db))

    app_file = str(Path(__file__).resolve().parent.parent / "dashboard" / "app.py")
    at = AppTest.from_file(app_file, default_timeout=15)
    at.run()
    at.sidebar.radio[1].set_value("Threat Detection").run()
    assert not at.exception

    # Page 1 should show 10 expander cards while preserving all 15 alerts & matching count
    assert len(at.expander) == 10
    assert any("Showing 1–10 of 15 matching alert(s)" in c.value for c in at.caption)
    # Navigating to page 2 shows remaining 5 expanders
    at.number_input[0].set_value(2).run()
    assert not at.exception
    assert len(at.expander) == 5
    assert any("Showing 11–15 of 15 matching alert(s)" in c.value for c in at.caption)

    # Underlying snapshot still retains all 15 alerts and 15 incidents
    svc = at.session_state["dashboard_service"]
    snap = svc.get_state().snapshot
    assert len(snap.active_alerts) == 15
    assert len(snap.incident_history) == 15
    svc.shutdown()
