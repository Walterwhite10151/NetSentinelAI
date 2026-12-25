"""M5 tests: ambiguous PCAP-to-CSV flow label handling, directionality, duplicate accounting, and storage/RAM budgets."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from scapy.all import IP, TCP, Ether, wrpcap  # type: ignore[import-untyped]

from data_pipeline.feature_engineering import extract_raw_flows_from_pcap
from data_pipeline.label_mapping import UNKNOWN_LABEL
from scripts.provision_datasets import main as provision_cli_main
from scripts.validate_dataset import main as validate_cli_main
from training.dataset_preparer import match_pcap_flows_with_csv_labels
from training.dataset_provisioning import check_storage_and_memory_budget
from training.dataset_validator import validate_pcap_csv_label_compatibility


def test_pcap_csv_matcher_refuses_silent_ambiguous_assignment_and_tracks_stats(tmp_path: Path):
    cli_mac = "aa:bb:cc:dd:ee:01"
    srv_mac = "00:11:22:33:44:55"
    base_ts = 1700020000.0

    # Flow 1: unambiguous forward match (BENIGN)
    p1 = Ether(src=cli_mac, dst=srv_mac) / IP(src="10.0.0.1", dst="93.184.216.34") / TCP(sport=50001, dport=443, flags="S") / b"hi"
    p1.time = base_ts

    # Flow 2: ambiguous 5-tuple with conflicting CSV labels (BENIGN vs Bot at same timestamp!)
    p2 = Ether(src=cli_mac, dst=srv_mac) / IP(src="10.0.0.2", dst="203.0.113.50") / TCP(sport=50002, dport=8080, flags="S") / b"c2"
    p2.time = base_ts + 10.0

    # Flow 3: reverse-direction match + agreeing duplicate CSV records (DDoS)
    p3 = Ether(src=cli_mac, dst=srv_mac) / IP(src="10.0.0.3", dst="203.0.113.60") / TCP(sport=50003, dport=80, flags="S") / b"flood"
    p3.time = base_ts + 20.0

    # Flow 4: unmatched flow (timestamp delta > max_time_delta_sec)
    p4 = Ether(src=cli_mac, dst=srv_mac) / IP(src="10.0.0.4", dst="203.0.113.70") / TCP(sport=50004, dport=22, flags="S") / b"ssh"
    p4.time = base_ts + 50.0

    pcap_path = tmp_path / "m5_match_test.pcap"
    wrpcap(str(pcap_path), [p1, p2, p3, p4])

    def _iso(ts: float) -> str:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()

    csv_rows = [
        "Source IP,Destination IP,Source Port,Destination Port,Protocol,Timestamp,Flow Duration,Total Fwd Packets,Label",
        f"10.0.0.1,93.184.216.34,50001,443,6,{_iso(base_ts + 0.1)},1000,1,BENIGN",
        f"10.0.0.2,203.0.113.50,50002,8080,6,{_iso(base_ts + 10.0)},1000,1,BENIGN",
        f"10.0.0.2,203.0.113.50,50002,8080,6,{_iso(base_ts + 10.2)},1000,1,Bot",
        f"203.0.113.60,10.0.0.3,80,50003,6,{_iso(base_ts + 20.0)},1000,1,DDoS",
        f"203.0.113.60,10.0.0.3,80,50003,6,{_iso(base_ts + 20.5)},1000,1,DDoS",
        f"10.0.0.4,203.0.113.70,50004,22,6,{_iso(base_ts + 500.0)},1000,1,SSH-Patator",
        f"10.0.0.99,203.0.113.99,60000,9999,6,{_iso(base_ts + 30.0)},1000,1,PortScan",  # unmatched CSV row
    ]
    csv_path = tmp_path / "TrafficLabelling.csv"
    csv_path.write_text("\n".join(csv_rows) + "\n", encoding="utf-8")

    flows = extract_raw_flows_from_pcap(pcap_path)
    labels, report = match_pcap_flows_with_csv_labels(
        flows=flows,
        csv_path=csv_path,
        max_time_delta_sec=120.0,
        ambiguous_window_sec=2.0,
    )

    assert len(labels) == 4
    assert labels[0] == "BENIGN"
    assert labels[1] == UNKNOWN_LABEL  # Never silently picks BENIGN or Bot!
    assert labels[2] == "DDoS"
    assert labels[3] == UNKNOWN_LABEL

    assert report["total_labeled_records"] == 7
    assert report["total_flows"] == 4
    assert report["matched_flows"] == 2
    assert report["ambiguous_matches"] == 1
    assert report["unmatched_flows"] == 1
    assert report["forward_direction_matches"] == 1
    assert report["reverse_direction_matches"] == 1
    assert report["duplicate_matches"] >= 1
    assert report["unmatched_csv_records"] == 5
    assert report["canonical_class_distribution_after_matching"]["NORMAL"] == 1
    assert report["canonical_class_distribution_after_matching"]["DOS_DDOS"] == 1
    assert report["canonical_class_distribution_after_matching"][UNKNOWN_LABEL] == 2

    compat = validate_pcap_csv_label_compatibility(pcap_path, csv_path)
    assert compat["supports_canonical_l3_bytes"] is True
    assert compat["match_report"]["ambiguous_matches"] == 1

    out_json = tmp_path / "compat.json"
    assert validate_cli_main([str(pcap_path), "--compare-csv", str(csv_path), "--output-json", str(out_json)]) == 0
    parsed = json.loads(out_json.read_text(encoding="utf-8"))
    assert parsed["label_compatibility"]["match_report"]["ambiguous_matches"] == 1


def test_storage_and_memory_budget_check_and_cli(tmp_path: Path):
    ok_check = check_storage_and_memory_budget("cic_ids2017_traffic_labelling", datasets_root=tmp_path / "datasets")
    assert ok_check.free_disk_gb > 0.0

    # Simulate insufficient disk space vs 500 TB requirement
    fail_check = check_storage_and_memory_budget(
        "cic_ids2017_pcap",
        datasets_root=tmp_path / "datasets",
        required_disk_gb_override=500_000.0,
    )
    assert fail_check.disk_sufficient is False
    assert any("Insufficient free disk space" in w for w in fail_check.warnings)

    budget_json = tmp_path / "budget.json"
    assert (
        provision_cli_main(
            [
                "--datasets-root",
                str(tmp_path / "datasets"),
                "--check-storage",
                "--output-json",
                str(budget_json),
            ]
        )
        == 0
    )
    data = json.loads(budget_json.read_text(encoding="utf-8"))
    assert "cic_ids2017_pcap" in data["storage_budgets"]
    assert "cse_cic_ids2018_pcap" in data["storage_budgets"]
