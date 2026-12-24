"""Leak-resistant split validation wrapper around Krish's DatasetSplitter."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Sequence

import numpy as np

from data_pipeline.config import SplitConfig
from data_pipeline.dataset_splitting import DatasetSplitter, SplitResult


@dataclass(frozen=True)
class LeakageAuditReport:
    """Audit verifying strict disjointness and detecting cross-split duplicate/group overlap."""

    train_val_index_overlap: int
    train_test_index_overlap: int
    val_test_index_overlap: int
    train_val_feature_duplicates: int
    train_test_feature_duplicates: int
    val_test_feature_duplicates: int
    group_overlap_train_test: int
    session_overlap_train_test: int
    is_index_disjoint: bool
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "train_val_index_overlap": self.train_val_index_overlap,
            "train_test_index_overlap": self.train_test_index_overlap,
            "val_test_index_overlap": self.val_test_index_overlap,
            "train_val_feature_duplicates": self.train_val_feature_duplicates,
            "train_test_feature_duplicates": self.train_test_feature_duplicates,
            "val_test_feature_duplicates": self.val_test_feature_duplicates,
            "group_overlap_train_test": self.group_overlap_train_test,
            "session_overlap_train_test": self.session_overlap_train_test,
            "is_index_disjoint": self.is_index_disjoint,
            "warnings": list(self.warnings),
        }


def _hash_rows(X: np.ndarray) -> set[bytes]:
    arr = np.asarray(X, dtype=np.float64)
    digests: set[bytes] = set()
    for i in range(arr.shape[0]):
        row = np.where(arr[i] == 0.0, 0.0, arr[i])
        digests.add(hashlib.blake2b(row.tobytes(), digest_size=16).digest())
    return digests


def audit_cross_split_leakage(
    X_train: np.ndarray,
    X_val: np.ndarray,
    X_test: np.ndarray,
    train_indices: Sequence[int] | None = None,
    val_indices: Sequence[int] | None = None,
    test_indices: Sequence[int] | None = None,
    groups_train: Sequence[Any] | None = None,
    groups_test: Sequence[Any] | None = None,
    sessions_train: Sequence[Any] | None = None,
    sessions_test: Sequence[Any] | None = None,
) -> LeakageAuditReport:
    """Detect index overlaps, exact duplicate feature vectors, and group/session overlaps across splits."""
    tv_idx = len(set(train_indices) & set(val_indices)) if (train_indices is not None and val_indices is not None) else 0
    tt_idx = len(set(train_indices) & set(test_indices)) if (train_indices is not None and test_indices is not None) else 0
    vt_idx = len(set(val_indices) & set(test_indices)) if (val_indices is not None and test_indices is not None) else 0

    h_tr = _hash_rows(X_train)
    h_va = _hash_rows(X_val)
    h_te = _hash_rows(X_test)
    tv_dup = len(h_tr & h_va)
    tt_dup = len(h_tr & h_te)
    vt_dup = len(h_va & h_te)

    grp_ov = (
        len({str(g) for g in groups_train} & {str(g) for g in groups_test})
        if (groups_train is not None and groups_test is not None)
        else 0
    )
    ses_ov = (
        len({str(s) for s in sessions_train} & {str(s) for s in sessions_test})
        if (sessions_train is not None and sessions_test is not None)
        else 0
    )

    warnings: list[str] = []
    is_disjoint = (tv_idx == 0) and (tt_idx == 0) and (vt_idx == 0)
    if not is_disjoint:
        warnings.append(
            f"CRITICAL: Index overlap detected (train-val={tv_idx}, train-test={tt_idx}, val-test={vt_idx})."
        )
    if tt_dup > 0 or tv_dup > 0 or vt_dup > 0:
        warnings.append(
            f"Exact duplicate feature vectors span splits (train-val={tv_dup}, train-test={tt_dup}, "
            f"val-test={vt_dup}); metrics may be slightly optimistic if duplicate flows exist across sessions."
        )
    if grp_ov > 0:
        warnings.append(f"{grp_ov} group identifier(s) appear in both train and test.")
    if ses_ov > 0:
        warnings.append(f"{ses_ov} capture session(s) appear in both train and test.")

    return LeakageAuditReport(
        train_val_index_overlap=tv_idx,
        train_test_index_overlap=tt_idx,
        val_test_index_overlap=vt_idx,
        train_val_feature_duplicates=tv_dup,
        train_test_feature_duplicates=tt_dup,
        val_test_feature_duplicates=vt_dup,
        group_overlap_train_test=grp_ov,
        session_overlap_train_test=ses_ov,
        is_index_disjoint=is_disjoint,
        warnings=warnings,
    )


class SplitManager:
    """Wrapper around data_pipeline.DatasetSplitter adding leakage verification."""

    def __init__(self, config: SplitConfig | None = None) -> None:
        self.config = config or SplitConfig()
        self.splitter = DatasetSplitter(config=self.config)

    def split_and_audit(
        self,
        X: np.ndarray,
        labels: Sequence[str],
        timestamps: Sequence[Any] | None = None,
        groups: Sequence[Any] | None = None,
        sessions: Sequence[Any] | None = None,
    ) -> tuple[SplitResult, LeakageAuditReport]:
        """Compute disjoint splits via DatasetSplitter and audit cross-split leakage."""
        res = self.splitter.split(
            labels=labels,
            timestamps=timestamps,
            groups=groups,
            sessions=sessions,
        )
        g_tr = [groups[i] for i in res.train_indices] if groups is not None else None
        g_te = [groups[i] for i in res.test_indices] if groups is not None else None
        s_tr = [sessions[i] for i in res.train_indices] if sessions is not None else None
        s_te = [sessions[i] for i in res.test_indices] if sessions is not None else None

        audit = audit_cross_split_leakage(
            X_train=X[res.train_indices],
            X_val=X[res.val_indices],
            X_test=X[res.test_indices],
            train_indices=res.train_indices.tolist(),
            val_indices=res.val_indices.tolist(),
            test_indices=res.test_indices.tolist(),
            groups_train=g_tr,
            groups_test=g_te,
            sessions_train=s_tr,
            sessions_test=s_te,
        )
        return res, audit
