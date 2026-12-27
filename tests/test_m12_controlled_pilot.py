"""M12 controlled local pilot tests:
- Phase 1: startup port conflict, DB corruption, invalid profile, and capture privilege errors
- Phase 3: multi-device baseline isolation, warm-up, drift, anti-poisoning, and restart recovery
- Phase 4: incident verdict/origin filtering & investigation summary rendering
- Phase 5: non-destructive SQLite archival, opt-in retention, online backup/restore, and manage_db CLI
"""

from __future__ import annotations

import json
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path

from streamlit.testing.v1 import AppTest

from dashboard.models import DashboardMode
from dashboard.service import DashboardDataService, classify_device_identity, filter_incidents
from detection.alert_store import SQLiteIncidentStore
from detection.contracts import IncidentHistoryRecord, RawNetworkFlow
from detection.local_baseline import LocalBaselineTracker
from detection.model_manager import ModelManager
from detection.pipeline import NetSentinelPipeline
from scripts.manage_db import main as manage_db_main
from scripts.start_netsentinel import check_port_available, run_preflight_checks
from tests.helpers.synthetic_data import generate_synthetic_flows


def _make_flow(
    fid: str,
    ts: datetime,
    *,
    cls_label: str = "NORMAL",
    src_ip: str = "10.10.0.10",
    dst_ip: str = "192.168.10.20",
    dst_port: int = 443,
    device_id: str | None = None,
    src_mac: str | None = None,
    identity_status: str = "configured",
    byte_scale: float = 1.0,
) -> RawNetworkFlow:
    df, y = generate_synthetic_flows(n_per_class=10, seed=42)
    row = df[y == cls_label].iloc[0]
    fwd_p = max(1, int(round(row["total_fwd_packets"])))
    bwd_p = max(0, int(round(row["total_bwd_packets"])))
    tot_p = max(1, fwd_p + bwd_p)
    return RawNetworkFlow(
        flow_id=fid,
        timestamp_utc=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=51234,
        dst_port=dst_port,
        protocol="TCP",
        flow_duration_ms=max(1.0, float(row["flow_duration_ms"]) * byte_scale),
        total_fwd_packets=fwd_p,
        total_bwd_packets=bwd_p,
        total_fwd_bytes=max(40, int(round(row["total_fwd_bytes"] * byte_scale))),
        total_bwd_bytes=max(0, int(round(row["total_bwd_bytes"] * byte_scale))),
        fwd_pkt_len_mean=max(40.0, float(row["fwd_packet_len_mean"]) * byte_scale),
        fwd_pkt_len_std=float(row["fwd_packet_len_std"]),
        bwd_pkt_len_mean=float(row["bwd_packet_len_mean"]),
        bwd_pkt_len_std=float(row["bwd_packet_len_std"]),
        pkt_len_min=float(row["packet_len_min"]),
        pkt_len_max=max(40.0, float(row["packet_len_max"]) * byte_scale),
        flow_iat_mean_ms=float(row["flow_iat_mean_ms"]),
        flow_iat_std_ms=float(row["flow_iat_std_ms"]),
        fwd_iat_mean_ms=float(row["fwd_iat_mean_ms"]),
        bwd_iat_mean_ms=float(row["bwd_iat_mean_ms"]),
        syn_count=max(0, int(round(row["syn_flag_ratio"] * tot_p))),
        ack_count=max(0, int(round(row["ack_flag_ratio"] * tot_p))),
        fin_count=max(0, int(round(row["fin_flag_ratio"] * tot_p))),
        rst_count=max(0, int(round(row["rst_flag_ratio"] * tot_p))),
        psh_count=max(0, int(round(row["psh_flag_ratio"] * tot_p))),
        src_unique_dst_ports_window=max(1, int(round(row["src_unique_dst_ports_window"]))),
        device_id=device_id,
        src_mac=src_mac,
        identity_status=identity_status,
    )


def test_m12_preflight_detects_occupied_port_corrupt_db_and_missing_capture_privileges(
    trained_model_manager: ModelManager, tmp_path: Path, monkeypatch
):
    """Startup preflight rejects occupied ports, corrupt DBs, and unprivileged capture cleanly."""
    models_root = tmp_path / "m"
    trained_model_manager.save_bundle(models_root / "candidate_003_test")
    base_db = tmp_path / "b.db"
    inc_db = tmp_path / "i.db"

    # 1. Occupied port failure
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        busy_port = occupied.getsockname()[1]
        ok, reason = check_port_available(busy_port)
        assert ok is False and "already accepting" in (reason or "")
        rep_port = run_preflight_checks(
            mode="LIVE",
            interface=None,
            models_root=str(models_root),
            model_profile="candidate_003_test",
            baseline_db=str(base_db),
            incident_db=str(inc_db),
            port=busy_port,
        )
        assert rep_port["port_available"] is False
        assert any(f"Port {busy_port}" in e for e in rep_port["errors"])

    # 2. Corrupted SQLite file failure
    corrupt_inc = tmp_path / "corrupt.db"
    corrupt_inc.write_bytes(b"NOT_A_VALID_SQLITE_HEADER" * 16)
    rep_db = run_preflight_checks(
        mode="LIVE",
        interface=None,
        models_root=str(models_root),
        model_profile="candidate_003_test",
        baseline_db=str(base_db),
        incident_db=str(corrupt_inc),
    )
    assert rep_db["incident_db_writable"] is False
    assert any("Incident DB" in e for e in rep_db["errors"])

    # 3. Missing raw capture privilege probe failure (without crashing or DEMO fallback)
    import scripts.start_netsentinel as launcher
    from agent.platform_adapter import InterfaceInfo, PlatformAdapter

    fake_iface = InterfaceInfo(name="Wi-Fi", description="Wi-Fi")
    monkeypatch.setattr(PlatformAdapter, "list_interfaces", lambda self: [fake_iface])
    monkeypatch.setattr(
        launcher,
        "_probe_capture_privilege",
        lambda iface: (False, f"Missing raw capture privileges on {iface!r} (Admin-only Mode)"),
    )
    rep_priv = run_preflight_checks(
        mode="LIVE",
        interface="Wi-Fi",
        models_root=str(models_root),
        model_profile="candidate_003_test",
        baseline_db=str(base_db),
        incident_db=str(inc_db),
        check_capture_privileges=True,
    )
    assert rep_priv["mode"] == "LIVE"
    assert rep_priv["capture_privileges_ok"] is False
    assert any("Missing raw capture privileges" in e for e in rep_priv["errors"])


def test_m12_sqlite_archive_before_evict_never_silently_deletes_and_supports_backup_restore(
    trained_model_manager: ModelManager, tmp_path: Path
):
    """Incident archival preserves IDs & timestamps before active trimming, and backup/restore verify integrity."""
    inc_db = tmp_path / "inc.db"
    arch_dir = tmp_path / "archives"
    t_now = datetime.now(timezone.utc)
    t_old = t_now - timedelta(days=45)

    # Build real IncidentHistoryRecords through pipeline
    pipe = NetSentinelPipeline(
        model_manager=trained_model_manager,
        auto_discover_models=False,
    )
    alerts = []
    for idx in range(5):
        ts = t_old + timedelta(seconds=idx) if idx < 2 else t_now + timedelta(seconds=idx)
        out = pipe.process_flows(
            [
                _make_flow(
                    f"arc-{idx}",
                    ts,
                    cls_label="BRUTE_FORCE",
                    src_ip=f"10.5.0.{10 + idx}",
                    dst_port=2200 + idx,
                    device_id="srv-target",
                )
            ],
            update_baseline=False,
        )
        assert out.incident_history if hasattr(out, "incident_history") else out.snapshot.incident_history
        alerts.append(out.updated_incidents[0])
    pipe.shutdown()

    # 1. With auto_archive_on_overflow=False & allow_unarchived_prune=False, never delete silently
    store_no_del = SQLiteIncidentStore(
        tmp_path / "no_silent_del.db",
        auto_archive_on_overflow=False,
        allow_unarchived_prune=False,
    )
    for seq, rec in enumerate(alerts, start=1):
        assert store_no_del.upsert_incident(rec, seq=seq, max_incidents=3) is True
    st_no_del = store_no_del.get_status()
    assert st_no_del["stored_incidents"] == 5
    assert st_no_del["eviction_skipped"] > 0
    assert st_no_del["retention_warning"] is not None
    store_no_del.close()

    # 2. With auto_archive_on_overflow=True, overflowing incidents move to archive JSONL first
    store = SQLiteIncidentStore(inc_db, archive_dir=arch_dir, auto_archive_on_overflow=True)
    for seq, rec in enumerate(alerts, start=1):
        assert store.upsert_incident(rec, seq=seq, max_incidents=3) is True
    st = store.get_status()
    assert st["stored_incidents"] == 3
    assert st["archived_incidents"] == 2
    assert st["last_archive_path"] is not None
    arch_lines = [json.loads(line) for line in Path(st["last_archive_path"]).read_text(encoding="utf-8").splitlines()]
    assert len(arch_lines) == 2
    archived_ids = {entry["incident_id"] for entry in arch_lines}
    assert archived_ids == {alerts[0].incident_id, alerts[1].incident_id}
    assert arch_lines[0]["first_seen_utc"] == alerts[0].first_seen_utc.isoformat()

    # 3. Backup, corrupt backup rejection, and verified restore + CLI manage_db
    integ = store.verify_integrity()
    assert integ["ok"] is True
    metrics = store.get_db_metrics()
    assert metrics["stored_incidents"] == 3
    assert metrics["archive_files"] == 1
    assert "idx_incident_history_last_seen" in metrics["indexes"]

    bak_path = tmp_path / "backups" / "inc.db.bak"
    bkp_res = store.backup_database(bak_path)
    assert bkp_res["ok"] is True and bkp_res["backed_up_incidents"] == 3
    store.close()

    bad_bak = tmp_path / "backups" / "bad.bak"
    bad_bak.write_bytes(b"CORRUPT_BACKUP_BYTES" * 10)
    assert SQLiteIncidentStore.restore_database(bad_bak, inc_db)["ok"] is False

    rst_target = tmp_path / "restored_inc.db"
    rst_target.write_bytes(b"PRE_EXISTING_STUB")
    rst_res = SQLiteIncidentStore.restore_database(bak_path, rst_target, safety_backup=True)
    assert rst_res["ok"] is True and rst_res["restored_incidents"] == 3
    assert Path(rst_res["pre_restore_backup"]).exists()

    # 4. Explicit opt-in archival dry-run vs --apply via manage_db CLI
    arch_cli_db = tmp_path / "cli_arc.db"
    s_cli = SQLiteIncidentStore(arch_cli_db, archive_dir=tmp_path / "cli_archives", auto_archive_on_overflow=True)
    for seq, rec in enumerate(alerts, start=1):
        s_cli.upsert_incident(rec, seq=seq, max_incidents=50)
    s_cli.close()

    assert manage_db_main(["verify", "--incident-db", str(arch_cli_db)]) == 0
    assert manage_db_main(["archive", "--incident-db", str(arch_cli_db), "--days", "30"]) == 0
    # Dry-run leaves all 5 active incidents intact
    s_check1 = SQLiteIncidentStore(arch_cli_db)
    assert s_check1.get_status()["stored_incidents"] == 5
    s_check1.close()

    # --apply archives the 2 45-day-old incidents cleanly leaving 3 active recent incidents
    assert manage_db_main(["archive", "--incident-db", str(arch_cli_db), "--days", "30", "--apply"]) == 0
    s_check2 = SQLiteIncidentStore(arch_cli_db)
    assert s_check2.get_status()["stored_incidents"] == 3
    s_check2.close()


def test_m12_multi_device_baseline_isolation_anti_poisoning_and_restart_recovery(
    tmp_path: Path,
):
    """Distinct devices maintain isolated baselines, resist malicious/anomaly poisoning, and recover after restart."""
    import numpy as np
    from data_pipeline.config import PreprocessingConfig
    from data_pipeline.preprocessing import FlowPreprocessor
    from detection.model_manager import TrainingConfig
    from detection.schema import CANONICAL_CLASSES, CANONICAL_FEATURE_NAMES

    rng = np.random.default_rng(101)
    prep = FlowPreprocessor(config=PreprocessingConfig(scaling_strategy="none"))
    t0 = datetime(2026, 6, 1, 9, 0, 0, tzinfo=timezone.utc)

    # Fit a clean canonical ModelManager directly on transformed RawNetworkFlow examples so NORMAL vs attack are crisp
    samples_raw = []
    samples_y = []
    for cls_name in CANONICAL_CLASSES:
        scale = 1.0 if cls_name == "NORMAL" else (18.0 + float(CANONICAL_CLASSES.index(cls_name)) * 2.5)
        for k in range(12):
            samples_raw.append(
                _make_flow(
                    f"fit-{cls_name}-{k}",
                    t0 + timedelta(seconds=k),
                    cls_label="NORMAL",
                    dst_port=443 if cls_name == "NORMAL" else 22,
                    device_id="fit-dev",
                    byte_scale=scale + float(k) * 0.02,
                )
            )
            samples_y.append(cls_name)
    fit_batch = prep.transform(samples_raw)
    X_fit = np.asarray(fit_batch.features, dtype=np.float64)
    mgr = ModelManager.fit_from_canonical(
        X_fit,
        samples_y,
        bundle_version="2.0.0-m12-test",
        config=TrainingConfig(n_estimators_rf=15, n_estimators_xgb=15, calibration_cv=2, random_state=42),
    )

    base_db = tmp_path / "multi_base.db"
    inc_db = tmp_path / "multi_inc.db"
    tracker1 = LocalBaselineTracker(db_path=base_db, min_warmup_flows=15, drift_z_threshold=3.5)
    pipe1 = NetSentinelPipeline(
        model_manager=mgr,
        preprocessor=prep,
        baseline_tracker=tracker1,
        incident_db_path=inc_db,
        auto_discover_models=False,
    )

    # Warm up dev-alpha (verified) and dev-beta (verified), plus observe a MAC-derived scope
    warmup_alpha = [
        _make_flow(
            f"a-{i}",
            t0 + timedelta(seconds=i),
            cls_label="NORMAL",
            src_ip="10.1.0.10",
            dst_port=443,
            device_id="dev-alpha",
            src_mac="00:11:22:33:44:55",
            byte_scale=1.0,
        )
        for i in range(16)
    ]
    warmup_beta = [
        _make_flow(
            f"b-{i}",
            t0 + timedelta(seconds=20 + i),
            cls_label="NORMAL",
            src_ip="10.1.0.11",
            dst_port=443,
            device_id="dev-beta",
            src_mac="00:11:22:33:44:66",
            byte_scale=1.0,
        )
        for i in range(16)
    ]
    mac_only = [
        _make_flow(
            f"m-{i}",
            t0 + timedelta(seconds=40 + i),
            cls_label="NORMAL",
            src_ip="10.1.0.12",
            dst_port=443,
            device_id=None,
            src_mac="00:11:22:33:44:77",
            identity_status="unspecified",
            byte_scale=1.0,
        )
        for i in range(4)
    ]
    pipe1.process_flows(warmup_alpha + warmup_beta + mac_only, update_baseline=True)

    # Anti-poisoning: send attack spike exclusively on dev-beta while dev-alpha is inactive
    attack_beta = _make_flow(
        "b-atk",
        t0 + timedelta(seconds=60),
        cls_label="NORMAL",
        src_ip="10.1.0.11",
        dst_port=22,
        device_id="dev-beta",
        src_mac="00:11:22:33:44:66",
        byte_scale=25.0,
    )
    out_atk = pipe1.process_flows([attack_beta], update_baseline=True)
    assert out_atk.report is not None and out_atk.report.verdict_counts["NORMAL"] == 0
    snap1 = out_atk.snapshot
    by_scope1 = {d.host_scope: d for d in snap1.device_inventory}

    assert by_scope1["device:dev-alpha"].baseline_status == "READY"
    assert by_scope1["device:dev-alpha"].observed_flows == 16
    assert by_scope1["device:dev-beta"].baseline_status == "READY"
    # Poison guard ensures dev-beta's baseline observed_flows did NOT absorb the attack flow
    assert by_scope1["device:dev-beta"].observed_flows == 16

    # MAC-derived scope must NEVER be classified as verified physical owner
    mac_scope = next(d for sc, d in by_scope1.items() if sc.startswith("mac:"))
    assert classify_device_identity(mac_scope).tier == "MAC_DERIVED"
    assert classify_device_identity(mac_scope).is_verified_device is False
    assert classify_device_identity(by_scope1["device:dev-alpha"]).tier == "VERIFIED"

    pipe1.shutdown(close_baseline=True)

    # Recover across fresh restart
    tracker2 = LocalBaselineTracker(db_path=base_db, min_warmup_flows=15, drift_z_threshold=3.5)
    pipe2 = NetSentinelPipeline(
        model_manager=mgr,
        preprocessor=prep,
        baseline_tracker=tracker2,
        incident_db_path=inc_db,
        auto_discover_models=False,
    )
    snap2 = pipe2.get_dashboard_snapshot()
    by_scope2 = {d.host_scope: d for d in snap2.device_inventory}
    assert by_scope2["device:dev-alpha"].observed_flows == 16
    assert by_scope2["device:dev-beta"].observed_flows == 16
    assert by_scope2["device:dev-alpha"].baseline_status == "READY"
    assert tracker2.verify_integrity()["ok"] is True
    assert tracker2.get_db_metrics()["tracked_scopes"] == 3
    pipe2.shutdown(close_baseline=True)


def test_m12_incident_investigation_filters_and_ui_clarity(
    trained_model_manager: ModelManager, tmp_path: Path, monkeypatch
):
    """Incident filtering supports verdict/origin/model search and renders investigation summary cleanly."""
    base_db = tmp_path / "ui_b.db"
    inc_db = tmp_path / "ui_i.db"
    b_dir = tmp_path / "ui_models" / "candidate_003"
    trained_model_manager.save_bundle(b_dir)
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=timezone.utc)

    pipe = NetSentinelPipeline(
        model_bundle_dir=b_dir,
        baseline_tracker=LocalBaselineTracker(db_path=base_db, min_warmup_flows=20),
        incident_db_path=inc_db,
        auto_discover_models=False,
    )
    out = pipe.process_flows(
        [
            _make_flow(
                "ui-1",
                t0,
                cls_label="BRUTE_FORCE",
                src_ip="10.9.9.9",
                dst_port=22,
                device_id="workstation-1",
                src_mac="00:11:22:33:44:88",
            )
        ]
    )
    incidents = out.snapshot.incident_history
    assert len(incidents) == 1
    assert filter_incidents(incidents, verdict=incidents[0].latest_alert.verdict.value) == incidents
    assert filter_incidents(incidents, detection_origin="direct_ml") == incidents
    assert filter_incidents(incidents, detection_origin="session_context_inherited") == []
    assert filter_incidents(incidents, search=trained_model_manager.bundle_version) == incidents
    pipe.shutdown(close_baseline=True)

    monkeypatch.setenv("NETSENTINEL_MODE", "LIVE")
    monkeypatch.setenv("NETSENTINEL_AUTO_CAPTURE", "0")
    monkeypatch.setenv("NETSENTINEL_MODELS_ROOT", str(b_dir.parent))
    monkeypatch.setenv("NETSENTINEL_MODEL_PROFILE", "candidate_003")
    monkeypatch.setenv("NETSENTINEL_BASELINE_DB", str(base_db))
    monkeypatch.setenv("NETSENTINEL_INCIDENT_DB", str(inc_db))

    app_file = str(Path(__file__).resolve().parent.parent / "dashboard" / "app.py")
    at = AppTest.from_file(app_file, default_timeout=15)
    at.run()
    at.sidebar.radio[1].set_value("Incident History").run()
    assert not at.exception
    assert any("Incident Investigation Summary" in h.value for h in at.markdown) or any(
        "What happened:" in h.value for h in at.markdown
    )
    assert any("Incident Persistence & Retention Health" in e.label for e in at.expander)
    at.session_state["dashboard_service"].shutdown()
