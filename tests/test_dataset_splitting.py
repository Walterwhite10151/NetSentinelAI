"""Unit tests for leak-resistant DatasetSplitter."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from data_pipeline.config import SplitConfig
from data_pipeline.dataset_splitting import DatasetSplitter


def test_stratified_split_disjoint_and_preserves_classes():
    labels = ["NORMAL"] * 40 + ["DOS_DDOS"] * 20 + ["PORT_SCAN"] * 10
    splitter = DatasetSplitter(SplitConfig(strategy="stratified", random_seed=42))
    res = splitter.split(labels)

    s_tr, s_va, s_te = set(res.train_indices), set(res.val_indices), set(res.test_indices)
    assert not (s_tr & s_va) and not (s_tr & s_te) and not (s_va & s_te)
    assert len(s_tr) + len(s_va) + len(s_te) == len(labels)
    for split_name in ("train", "val", "test"):
        assert res.class_counts[split_name]["NORMAL"] > 0
        assert res.class_counts[split_name]["DOS_DDOS"] > 0
        assert res.class_counts[split_name]["PORT_SCAN"] > 0
    # Missing canonical classes are reported honestly, never fabricated
    assert "BOTNET" in res.missing_classes_by_split["train"]


def test_time_based_split_with_embargo_respects_chronology():
    n = 30
    labels = ["NORMAL"] * n
    ts = pd.date_range("2026-01-01T00:00:00Z", periods=n, freq="10s")
    splitter = DatasetSplitter(
        SplitConfig(strategy="time_based", train_ratio=0.6, val_ratio=0.2, test_ratio=0.2, embargo_rows=1)
    )
    res = splitter.split(labels, timestamps=ts)

    assert len(res.dropped_embargo_indices) == 2
    assert max(res.train_indices) < min(res.val_indices)
    assert max(res.val_indices) < min(res.test_indices)


def test_time_based_split_embargo_seconds_and_missing_timestamps():
    n = 20
    labels = ["NORMAL"] * n
    ts = list(pd.date_range("2026-01-01T00:00:00Z", periods=n, freq="10s").as_unit("us"))
    ts[5] = pd.NaT  # missing timestamp must sort last without failing on read-only array
    splitter = DatasetSplitter(
        SplitConfig(strategy="time_based", train_ratio=0.5, val_ratio=0.25, test_ratio=0.25, embargo_seconds=20.0)
    )
    res = splitter.split(labels, timestamps=ts)
    assert len(res.dropped_embargo_indices) > 0
    assert 5 in res.test_indices.tolist()


def test_group_and_session_aware_splits_prevent_group_leakage():
    labels = ["NORMAL", "DOS_DDOS"] * 15
    groups = [f"ip-{i // 5}" for i in range(30)]  # 6 groups of 5
    sessions = [f"day-{i // 10}" for i in range(30)]  # 3 sessions of 10

    g_res = DatasetSplitter(SplitConfig(strategy="group_based", random_seed=7)).split(labels, groups=groups)
    for a, b in ((g_res.train_indices, g_res.val_indices), (g_res.train_indices, g_res.test_indices), (g_res.val_indices, g_res.test_indices)):
        assert not ({groups[i] for i in a} & {groups[i] for i in b})

    s_res = DatasetSplitter(SplitConfig(strategy="session_aware")).split(labels, sessions=sessions)
    for a, b in ((s_res.train_indices, s_res.val_indices), (s_res.train_indices, s_res.test_indices), (s_res.val_indices, s_res.test_indices)):
        assert not ({sessions[i] for i in a} & {sessions[i] for i in b})
    # Missing canonical classes must be reported explicitly in train/val/test metadata and warnings
    for missing_cls in ("PORT_SCAN", "BRUTE_FORCE", "BOTNET", "WEB_ATTACK"):
        assert missing_cls in s_res.missing_classes_by_split["train"]
    assert any("Split 'train' is missing canonical class(es)" in w for w in s_res.warnings)
