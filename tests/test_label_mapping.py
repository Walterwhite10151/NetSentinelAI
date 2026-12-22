"""Unit tests for LabelNormalizer taxonomy mapping and unknown/invalid handling."""

from __future__ import annotations

import pytest

from data_pipeline.label_mapping import INVALID_LABEL, UNKNOWN_LABEL, LabelNormalizer
from data_pipeline._schema_bridge import AttackCategory


def test_all_cic_canonical_classes_and_normalization():
    norm = LabelNormalizer(dataset_profile="cic_ids2017_traffic_labelling")
    cases = {
        "  benign ": AttackCategory.NORMAL.value,
        "BENIGN": AttackCategory.NORMAL.value,
        "DoS Hulk": AttackCategory.DOS_DDOS.value,
        "DoS GoldenEye": AttackCategory.DOS_DDOS.value,
        "DDoS": AttackCategory.DOS_DDOS.value,
        "DDOS attack-HOIC": AttackCategory.DOS_DDOS.value,
        "PortScan": AttackCategory.PORT_SCAN.value,
        "FTP-Patator": AttackCategory.BRUTE_FORCE.value,
        "SSH-Patator": AttackCategory.BRUTE_FORCE.value,
        "Bot": AttackCategory.BOTNET.value,
        "Web Attack \x96 Brute Force": AttackCategory.WEB_ATTACK.value,
        "Web Attack \u2013 XSS": AttackCategory.WEB_ATTACK.value,
        "Web Attack \ufffd Sql Injection": AttackCategory.WEB_ATTACK.value,
    }
    for raw, expected in cases.items():
        mapped, status = norm.normalize_one(raw)
        assert mapped == expected, f"Failed for {raw!r}"
        assert status == "mapped"


def test_unknown_never_becomes_normal_and_invalid_rejected():
    norm = LabelNormalizer(
        dataset_profile="cic_ids2017_traffic_labelling",
        unknown_label_policy="mark_unknown",
    )
    raw = ["BENIGN", "Infiltration", "Heartbleed", "BrandNewAttack", "", None, float("nan"), "Label"]
    normalized, keep, report = norm.normalize_sequence(raw)

    assert normalized[0] == "NORMAL"
    assert keep[0] is True

    # Out-of-taxonomy & unrecognized labels MUST become UNKNOWN, never NORMAL!
    assert normalized[1:4] == [UNKNOWN_LABEL, UNKNOWN_LABEL, UNKNOWN_LABEL]
    assert keep[1:4] == [True, True, True]

    # Invalid tokens MUST be rejected
    assert normalized[4:] == [INVALID_LABEL, INVALID_LABEL, INVALID_LABEL, INVALID_LABEL]
    assert keep[4:] == [False, False, False, False]

    assert report.canonical_counts["NORMAL"] == 1
    assert report.unknown_count == 3
    assert report.invalid_count == 4
    assert report.rejected_count == 4

    # With unknown_label_policy="reject", unknown rows are also excluded
    norm_reject = LabelNormalizer(
        dataset_profile="cic_ids2017_traffic_labelling",
        unknown_label_policy="reject",
    )
    _, keep_r, report_r = norm_reject.normalize_sequence(raw)
    assert keep_r == [True, False, False, False, False, False, False, False]
    assert report_r.rejected_count == 7


def test_unsw_conservative_mapping_and_custom_override():
    norm = LabelNormalizer(dataset_profile="unsw_nb15_raw_csv")
    assert norm.normalize_one("Normal")[0] == "NORMAL"
    assert norm.normalize_one("DoS")[0] == "DOS_DDOS"
    assert norm.normalize_one("Reconnaissance")[0] == "PORT_SCAN"
    for out_of_tax in ("Fuzzers", "Exploits", "Generic", "Shellcode", "Worms", "Backdoors"):
        lbl, status = norm.normalize_one(out_of_tax)
        assert lbl == UNKNOWN_LABEL
        assert status == "known_out_of_taxonomy"

    custom = LabelNormalizer(
        dataset_profile="canonical_csv",
        custom_mappings={"CustomScan": "PORT_SCAN"},
    )
    assert custom.normalize_one("customscan") == ("PORT_SCAN", "mapped")

    with pytest.raises(ValueError, match="Invalid target label"):
        LabelNormalizer(custom_mappings={"Bad": "NOT_A_CLASS"})
