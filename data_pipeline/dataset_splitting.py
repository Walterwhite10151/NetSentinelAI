"""Leak-resistant train/validation/test splitting utilities for network flow datasets."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Sequence

import numpy as np
import pandas as pd

from data_pipeline._schema_bridge import CANONICAL_CLASSES
from data_pipeline.config import SplitConfig
from data_pipeline.feature_engineering import timestamps_to_epoch_seconds


@dataclass(frozen=True)
class SplitResult:
    """Reproducible split indices and class/leakage diagnostics."""

    strategy: str
    random_seed: int
    train_indices: np.ndarray
    val_indices: np.ndarray
    test_indices: np.ndarray
    dropped_embargo_indices: np.ndarray
    class_counts: dict[str, dict[str, int]]
    class_fractions: dict[str, dict[str, float]]
    missing_classes_by_split: dict[str, list[str]]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "strategy": self.strategy,
            "random_seed": self.random_seed,
            "sizes": {
                "train": int(len(self.train_indices)),
                "val": int(len(self.val_indices)),
                "test": int(len(self.test_indices)),
                "dropped_embargo": int(len(self.dropped_embargo_indices)),
            },
            "class_counts": self.class_counts,
            "class_fractions": self.class_fractions,
            "missing_classes_by_split": self.missing_classes_by_split,
            "warnings": list(self.warnings),
        }


def _class_stats(
    labels: np.ndarray,
    indices: np.ndarray,
    all_present: list[str],
) -> tuple[dict[str, int], dict[str, float], list[str]]:
    counts = Counter({c: 0 for c in all_present})
    for lbl in labels[indices]:
        counts[str(lbl)] += 1
    total = max(len(indices), 1)
    fractions = {c: round(counts[c] / total, 6) for c in all_present}
    missing = [c for c in CANONICAL_CLASSES if counts.get(c, 0) == 0]
    return dict(counts), fractions, missing


class DatasetSplitter:
    """Splits flow datasets using stratified, time-based, group-based, or session-aware strategies.

    Never fabricates missing attack classes and explicitly warns about leakage risks.
    """

    def __init__(self, config: SplitConfig | None = None) -> None:
        self.config = config or SplitConfig()

    def split(
        self,
        labels: Sequence[str],
        timestamps: Sequence[Any] | None = None,
        groups: Sequence[Any] | None = None,
        sessions: Sequence[Any] | None = None,
    ) -> SplitResult:
        """Split sample indices into disjoint (train, val, test) arrays."""
        y = np.asarray([str(lbl) for lbl in labels], dtype=object)
        n = len(y)
        if n < 3:
            raise ValueError(f"Need at least 3 samples to produce train/val/test splits, got {n}.")

        cfg = self.config
        strategy = cfg.strategy
        warnings: list[str] = []
        dropped_embargo = np.empty(0, dtype=np.int64)

        if strategy == "stratified":
            train_idx, val_idx, test_idx, w = self._split_stratified(y)
            warnings.extend(w)
            if timestamps is not None or groups is not None:
                warnings.append(
                    "Stratified random split ignores temporal/group boundaries; "
                    "prefer 'time_based', 'group_based', or 'session_aware' to avoid flow leakage."
                )
        elif strategy == "time_based":
            if timestamps is None:
                warnings.append("No timestamps provided for 'time_based' split; falling back to existing row order.")
                order = np.arange(n, dtype=np.int64)
                ts_sec = None
            else:
                ts_sec = timestamps_to_epoch_seconds(timestamps)
                order = np.argsort(np.where(np.isnan(ts_sec), np.inf, ts_sec), kind="mergesort")
            train_idx, val_idx, test_idx, dropped_embargo, w = self._split_ordered_with_embargo(order, ts_sec)
            warnings.extend(w)
        elif strategy == "group_based":
            if groups is None:
                raise ValueError("strategy='group_based' requires `groups` sequence.")
            train_idx, val_idx, test_idx, w = self._split_grouped(y, np.asarray([str(g) for g in groups], dtype=object))
            warnings.extend(w)
        elif strategy == "session_aware":
            if sessions is not None:
                session_arr = np.asarray([str(s) for s in sessions], dtype=object)
                unique_sessions = list(dict.fromkeys(session_arr.tolist()))
                if len(unique_sessions) >= 3:
                    train_idx, val_idx, test_idx, w = self._split_grouped(y, session_arr, preserve_order=True)
                    warnings.extend(w)
                else:
                    warnings.append(
                        f"Only {len(unique_sessions)} capture session(s) present (< 3); "
                        "falling back to chronological time-based split within sessions."
                    )
                    if timestamps is not None:
                        ts_sec = timestamps_to_epoch_seconds(timestamps)
                        order = np.argsort(np.where(np.isnan(ts_sec), np.inf, ts_sec), kind="mergesort")
                    else:
                        ts_sec = None
                        order = np.arange(n, dtype=np.int64)
                    train_idx, val_idx, test_idx, dropped_embargo, w = self._split_ordered_with_embargo(order, ts_sec)
                    warnings.extend(w)
            elif timestamps is not None:
                warnings.append("No session identifiers supplied; using chronological time-based split.")
                ts_sec = timestamps_to_epoch_seconds(timestamps)
                order = np.argsort(np.where(np.isnan(ts_sec), np.inf, ts_sec), kind="mergesort")
                train_idx, val_idx, test_idx, dropped_embargo, w = self._split_ordered_with_embargo(order, ts_sec)
                warnings.extend(w)
            else:
                warnings.append(
                    "Neither sessions nor timestamps provided for 'session_aware'; "
                    "falling back to stratified split (verify temporal/session leakage manually)."
                )
                train_idx, val_idx, test_idx, w = self._split_stratified(y)
                warnings.extend(w)
        else:
            raise ValueError(f"Unsupported split strategy: {strategy!r}")

        # Verify strict disjointness
        s_tr, s_va, s_te = set(train_idx.tolist()), set(val_idx.tolist()), set(test_idx.tolist())
        assert not (s_tr & s_va) and not (s_tr & s_te) and not (s_va & s_te), "Splits must be disjoint!"

        all_present = sorted(set(CANONICAL_CLASSES) | set(y.tolist()))
        c_tr, f_tr, m_tr = _class_stats(y, train_idx, all_present)
        c_va, f_va, m_va = _class_stats(y, val_idx, all_present)
        c_te, f_te, m_te = _class_stats(y, test_idx, all_present)

        for split_name, missing in (("train", m_tr), ("val", m_va), ("test", m_te)):
            if missing:
                warnings.append(f"Split '{split_name}' is missing canonical class(es): {missing}")

        return SplitResult(
            strategy=strategy,
            random_seed=cfg.random_seed,
            train_indices=np.sort(train_idx),
            val_indices=np.sort(val_idx),
            test_indices=np.sort(test_idx),
            dropped_embargo_indices=np.sort(dropped_embargo),
            class_counts={"train": c_tr, "val": c_va, "test": c_te},
            class_fractions={"train": f_tr, "val": f_va, "test": f_te},
            missing_classes_by_split={"train": m_tr, "val": m_va, "test": m_te},
            warnings=warnings,
        )

    def _split_stratified(
        self,
        y: np.ndarray,
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray, list[str]]:
        rng = np.random.default_rng(self.config.random_seed)
        cfg = self.config
        train_parts: list[np.ndarray] = []
        val_parts: list[np.ndarray] = []
        test_parts: list[np.ndarray] = []
        warnings: list[str] = []

        for cls_name in sorted(set(y.tolist())):
            cls_idx = np.nonzero(y == cls_name)[0].copy()
            rng.shuffle(cls_idx)
            k = len(cls_idx)
            if k < 3:
                warnings.append(
                    f"Class '{cls_name}' has only {k} sample(s); assigning all to train split."
                )
                train_parts.append(cls_idx)
                continue
            n_val = max(1, int(round(k * cfg.val_ratio)))
            n_test = max(1, int(round(k * cfg.test_ratio)))
            if n_val + n_test >= k:
                n_val = 1
                n_test = 1
            n_train = k - n_val - n_test
            train_parts.append(cls_idx[:n_train])
            val_parts.append(cls_idx[n_train : n_train + n_val])
            test_parts.append(cls_idx[n_train + n_val :])

        train_idx = np.concatenate(train_parts) if train_parts else np.empty(0, dtype=np.int64)
        val_idx = np.concatenate(val_parts) if val_parts else np.empty(0, dtype=np.int64)
        test_idx = np.concatenate(test_parts) if test_parts else np.empty(0, dtype=np.int64)
        return train_idx, val_idx, test_idx, warnings

    def _split_ordered_with_embargo(
        self,
        order: np.ndarray,
        ts_sec: np.ndarray | None,
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, list[str]]:
        n = len(order)
        cfg = self.config
        warnings: list[str] = []
        train_end = max(1, int(round(n * cfg.train_ratio)))
        val_end = max(train_end + 1, int(round(n * (cfg.train_ratio + cfg.val_ratio))))
        val_end = min(val_end, n - 1)

        train_idx = order[:train_end]
        val_start = train_end
        test_start = val_end
        dropped: list[int] = []

        if cfg.embargo_rows > 0:
            emb1_end = min(val_end, val_start + cfg.embargo_rows)
            dropped.extend(order[val_start:emb1_end].tolist())
            val_start = emb1_end
            emb2_end = min(n, test_start + cfg.embargo_rows)
            dropped.extend(order[test_start:emb2_end].tolist())
            test_start = emb2_end

        if cfg.embargo_seconds > 0.0 and ts_sec is not None:
            tr_last_ts = ts_sec[train_idx[-1]]
            if np.isfinite(tr_last_ts):
                while val_start < val_end and np.isfinite(ts_sec[order[val_start]]) and (ts_sec[order[val_start]] - tr_last_ts) < cfg.embargo_seconds:
                    dropped.append(int(order[val_start]))
                    val_start += 1
            if val_start < val_end:
                va_last_ts = ts_sec[order[val_end - 1]]
                if np.isfinite(va_last_ts):
                    while test_start < n and np.isfinite(ts_sec[order[test_start]]) and (ts_sec[order[test_start]] - va_last_ts) < cfg.embargo_seconds:
                        dropped.append(int(order[test_start]))
                        test_start += 1

        val_idx = order[val_start:val_end]
        test_idx = order[test_start:]

        if len(val_idx) == 0 or len(test_idx) == 0:
            warnings.append("Embargo window exhausted val or test split; consider reducing embargo_rows/embargo_seconds.")

        return train_idx, val_idx, test_idx, np.asarray(dropped, dtype=np.int64), warnings

    def _split_grouped(
        self,
        y: np.ndarray,
        groups: np.ndarray,
        preserve_order: bool = False,
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray, list[str]]:
        cfg = self.config
        warnings: list[str] = []
        group_to_indices: dict[str, list[int]] = defaultdict(list)
        group_order: list[str] = []
        for idx, g in enumerate(groups):
            key = str(g)
            if key not in group_to_indices:
                group_order.append(key)
            group_to_indices[key].append(idx)

        if len(group_order) < 3:
            raise ValueError(
                f"Need at least 3 distinct groups for train/val/test group split, found {len(group_order)}."
            )

        if preserve_order:
            ordered_groups = group_order
            total = len(y)
            target_tr = total * cfg.train_ratio
            target_va = total * (cfg.train_ratio + cfg.val_ratio)
            train_parts: list[int] = []
            val_parts: list[int] = []
            test_parts: list[int] = []
            cum = 0
            for g_i, g in enumerate(ordered_groups):
                idxs = group_to_indices[g]
                remaining_groups = len(ordered_groups) - g_i
                if not train_parts or (cum < target_tr and remaining_groups > 2):
                    train_parts.extend(idxs)
                elif not val_parts or (cum < target_va and remaining_groups > 1):
                    val_parts.extend(idxs)
                else:
                    test_parts.extend(idxs)
                cum += len(idxs)
            return (
                np.asarray(train_parts, dtype=np.int64),
                np.asarray(val_parts, dtype=np.int64),
                np.asarray(test_parts, dtype=np.int64),
                warnings,
            )

        # Greedy size-balanced deterministic group assignment preserving group integrity
        rng = np.random.default_rng(cfg.random_seed)
        shuffled = list(group_order)
        rng.shuffle(shuffled)
        # Sort descending by group size for balanced bin packing
        shuffled.sort(key=lambda g: len(group_to_indices[g]), reverse=True)

        total = len(y)
        targets = {"train": total * cfg.train_ratio, "val": total * cfg.val_ratio, "test": total * cfg.test_ratio}
        buckets: dict[str, list[int]] = {"train": [], "val": [], "test": []}

        for g in shuffled:
            idxs = group_to_indices[g]
            # Prefer empty buckets first so all 3 splits are populated
            empty = [k for k in ("train", "val", "test") if not buckets[k]]
            if empty:
                chosen = empty[0]
            else:
                # Choose bucket with largest relative remaining deficit
                chosen = max(
                    ("train", "val", "test"),
                    key=lambda k: (targets[k] - len(buckets[k])) / max(targets[k], 1.0),
                )
            buckets[chosen].extend(idxs)

        return (
            np.asarray(buckets["train"], dtype=np.int64),
            np.asarray(buckets["val"], dtype=np.int64),
            np.asarray(buckets["test"], dtype=np.int64),
            warnings,
        )
