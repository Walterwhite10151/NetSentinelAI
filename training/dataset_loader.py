"""Dataset loading, schema validation, and leakage/quality auditing for training."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import pandas as pd

from data_pipeline.config import FeatureEngineeringConfig, IngestionConfig
from data_pipeline.feature_engineering import FeatureEngineer
from data_pipeline.ingestion import CSVIngestionEngine
from data_pipeline.label_mapping import LabelNormalizer
from data_pipeline.preprocessing import FlowPreprocessor
from detection.schema import (
    CANONICAL_CLASSES,
    CANONICAL_FEATURE_NAMES,
    CANONICAL_SCHEMA_HASH,
    SCHEMA_VERSION,
    SchemaValidationError,
    validate_feature_matrix,
    verify_schema_compatibility,
)

# Columns that must NEVER enter model feature matrices (target / identity / capture leakage).
SUSPICIOUS_LEAKAGE_COLUMNS: frozenset[str] = frozenset(
    {
        "label",
        "original_label",
        "normalized_label",
        "attack_category",
        "attack_cat",
        "is_attack",
        "y",
        "target",
        "flow_id",
        "src_ip",
        "dst_ip",
        "source_ip",
        "destination_ip",
        "timestamp",
        "timestamp_utc",
        "source_file",
        "filename",
        "capture_id",
        "session_id",
    }
)


@dataclass(frozen=True)
class DatasetAuditReport:
    """Quality, duplicate, label, and leakage audit summary for a canonical matrix."""

    split_name: str
    n_rows: int
    n_features: int
    non_finite_count: int
    exact_duplicate_rows: int
    contradictory_duplicate_groups: int
    class_counts: dict[str, int]
    missing_canonical_classes: list[str]
    constant_features: list[str]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "split_name": self.split_name,
            "n_rows": self.n_rows,
            "n_features": self.n_features,
            "non_finite_count": self.non_finite_count,
            "exact_duplicate_rows": self.exact_duplicate_rows,
            "contradictory_duplicate_groups": self.contradictory_duplicate_groups,
            "class_counts": dict(self.class_counts),
            "missing_canonical_classes": list(self.missing_canonical_classes),
            "constant_features": list(self.constant_features),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class PreparedDatasetSplits:
    """Validated train/val/test arrays loaded from Krish's data_pipeline output directory."""

    source_dir: str
    dataset_source: str
    byte_semantics: str
    schema_version: str
    schema_hash: str
    X_train: np.ndarray
    y_train: np.ndarray
    X_val: np.ndarray
    y_val: np.ndarray
    X_test: np.ndarray
    y_test: np.ndarray
    manifest: dict[str, Any]
    audits: dict[str, DatasetAuditReport]


def _row_feature_digest(row: np.ndarray) -> bytes:
    """Compute compact blake2b digest for exact float64 feature vector comparison."""
    # Round tiny float representation noise (+0.0 vs -0.0) deterministically.
    norm = np.where(row == 0.0, 0.0, row).astype(np.float64, copy=False)
    return hashlib.blake2b(norm.tobytes(), digest_size=16).digest()


def audit_feature_matrix(
    X: np.ndarray,
    y_labels: Sequence[str],
    split_name: str = "dataset",
) -> DatasetAuditReport:
    """Audit finiteness, exact duplicates, contradictory duplicates, constant cols, and labels."""
    arr = np.asarray(X, dtype=np.float64)
    y = np.asarray([str(lbl) for lbl in y_labels])
    if arr.ndim != 2 or arr.shape[1] != len(CANONICAL_FEATURE_NAMES):
        raise SchemaValidationError(
            f"Expected 2D matrix with {len(CANONICAL_FEATURE_NAMES)} features, got shape {arr.shape}."
        )
    if len(y) != arr.shape[0]:
        raise ValueError(f"Row count mismatch: X has {arr.shape[0]} rows, y has {len(y)}.")

    non_finite_count = int(np.sum(~np.isfinite(arr)))
    class_counts_raw = Counter(y.tolist())
    class_counts = {c: int(class_counts_raw.get(c, 0)) for c in CANONICAL_CLASSES}
    for extra_cls, cnt in class_counts_raw.items():
        if extra_cls not in class_counts:
            class_counts[extra_cls] = int(cnt)
    missing_classes = [c for c in CANONICAL_CLASSES if class_counts.get(c, 0) == 0]

    # Exact feature duplicate & contradictory label detection
    seen_labels_by_hash: dict[bytes, set[str]] = {}
    dup_rows = 0
    for i in range(arr.shape[0]):
        digest = _row_feature_digest(arr[i])
        lbl = str(y[i])
        existing = seen_labels_by_hash.get(digest)
        if existing is None:
            seen_labels_by_hash[digest] = {lbl}
        else:
            dup_rows += 1
            existing.add(lbl)
    contradictory = sum(1 for lbl_set in seen_labels_by_hash.values() if len(lbl_set) > 1)

    constant_features: list[str] = []
    if arr.shape[0] > 0:
        for j, name in enumerate(CANONICAL_FEATURE_NAMES):
            col = arr[:, j]
            finite = col[np.isfinite(col)]
            if finite.size == 0 or float(np.max(finite) - np.min(finite)) == 0.0:
                constant_features.append(name)

    warnings: list[str] = []
    if non_finite_count > 0:
        warnings.append(f"Split '{split_name}' contains {non_finite_count} non-finite values.")
    if contradictory > 0:
        warnings.append(
            f"Split '{split_name}' has {contradictory} contradictory duplicate feature vectors "
            "(identical 28 features assigned to multiple labels)."
        )
    if dup_rows > 0:
        warnings.append(
            f"Split '{split_name}' has {dup_rows} exact duplicate canonical feature vectors "
            "(may occur when metadata/timestamps differ)."
        )
    if missing_classes:
        warnings.append(f"Split '{split_name}' omits canonical classes: {missing_classes}")
    if constant_features:
        warnings.append(f"Split '{split_name}' has constant features: {constant_features}")

    return DatasetAuditReport(
        split_name=split_name,
        n_rows=int(arr.shape[0]),
        n_features=int(arr.shape[1]),
        non_finite_count=non_finite_count,
        exact_duplicate_rows=dup_rows,
        contradictory_duplicate_groups=contradictory,
        class_counts=class_counts,
        missing_canonical_classes=missing_classes,
        constant_features=constant_features,
        warnings=warnings,
    )


def audit_dataframe_leakage(columns: Sequence[str]) -> list[str]:
    """Identify any column names that indicate potential target/identifier leakage."""
    flagged: list[str] = []
    for col in columns:
        norm = str(col).strip().lower()
        if norm in SUSPICIOUS_LEAKAGE_COLUMNS or "label" in norm or "attack_cat" in norm:
            flagged.append(col)
    return flagged


def _load_single_npz(npz_path: Path, check_bounds: bool = True) -> tuple[np.ndarray, np.ndarray]:
    if not npz_path.is_file():
        raise FileNotFoundError(f"Prepared split file not found: {npz_path}")
    with np.load(npz_path, allow_pickle=False) as archive:
        required_keys = {"X", "y_label", "feature_names", "schema_version", "schema_hash"}
        missing = required_keys - set(archive.files)
        if missing:
            raise ValueError(f"Archive {npz_path} is missing required keys: {sorted(missing)}")

        schema_version = str(archive["schema_version"][0])
        schema_hash = str(archive["schema_hash"][0])
        verify_schema_compatibility(schema_version, schema_hash)

        feat_names = tuple(str(x) for x in archive["feature_names"].tolist())
        if feat_names != CANONICAL_FEATURE_NAMES:
            raise SchemaValidationError(
                f"Feature order mismatch in {npz_path.name}: expected {list(CANONICAL_FEATURE_NAMES)}, "
                f"got {list(feat_names)}."
            )

        X = np.asarray(archive["X"], dtype=np.float64)
        y_label = np.asarray([str(lbl) for lbl in archive["y_label"].tolist()], dtype=str)

    if X.shape[0] != len(y_label):
        raise ValueError(f"Row mismatch in {npz_path.name}: X={X.shape[0]}, y={len(y_label)}.")

    # Validate finite values and canonical bounds
    X = validate_feature_matrix(X, check_bounds=check_bounds)

    # Reject unknown/non-canonical labels in supervised training splits
    invalid_labels = sorted(set(y_label.tolist()) - set(CANONICAL_CLASSES))
    if invalid_labels:
        raise SchemaValidationError(
            f"Non-canonical labels found in {npz_path.name}: {invalid_labels}. "
            "Use --unknown-label-policy reject during preparation for supervised training."
        )
    return X, y_label


def _stratified_subsample(
    X: np.ndarray,
    y: np.ndarray,
    max_rows: int,
    random_state: int = 42,
) -> tuple[np.ndarray, np.ndarray]:
    """Deterministically subsample rows while preserving minority class representation."""
    n = len(y)
    if n <= max_rows:
        return X, y

    rng = np.random.default_rng(random_state)
    classes, counts = np.unique(y, return_counts=True)
    order = np.argsort(counts)  # Allocate smallest classes first so rare classes stay intact.
    remaining_budget = max_rows
    remaining_classes = len(classes)
    chosen_indices: list[np.ndarray] = []

    for idx_pos in order:
        cls_name = classes[idx_pos]
        cls_indices = np.nonzero(y == cls_name)[0]
        fair_share = max(1, remaining_budget // remaining_classes)
        take = min(len(cls_indices), fair_share)
        if take < len(cls_indices):
            selected = rng.choice(cls_indices, size=take, replace=False)
        else:
            selected = cls_indices
        chosen_indices.append(selected)
        remaining_budget -= take
        remaining_classes -= 1

    merged = np.sort(np.concatenate(chosen_indices))
    return X[merged], y[merged]


def load_prepared_splits(
    prepared_dir: str | Path,
    check_bounds: bool = True,
    max_train_rows: int | None = None,
    max_eval_rows: int | None = None,
    random_state: int = 42,
) -> PreparedDatasetSplits:
    """Load validated train/val/test .npz splits produced by data_pipeline.DataPipeline."""
    root = Path(prepared_dir)
    manifest_path = root / "dataset_manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing dataset_manifest.json in {root}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    verify_schema_compatibility(
        str(manifest.get("schema_version", "")),
        str(manifest.get("schema_hash", "")),
    )

    X_train, y_train = _load_single_npz(root / "train.npz", check_bounds=check_bounds)
    X_val, y_val = _load_single_npz(root / "val.npz", check_bounds=check_bounds)
    X_test, y_test = _load_single_npz(root / "test.npz", check_bounds=check_bounds)

    if max_train_rows is not None and len(y_train) > max_train_rows:
        X_train, y_train = _stratified_subsample(X_train, y_train, max_train_rows, random_state=random_state)
    if max_eval_rows is not None and len(y_val) > max_eval_rows:
        X_val, y_val = _stratified_subsample(X_val, y_val, max_eval_rows, random_state=random_state + 1)
    if max_eval_rows is not None and len(y_test) > max_eval_rows:
        X_test, y_test = _stratified_subsample(X_test, y_test, max_eval_rows, random_state=random_state + 2)

    audits = {
        "train": audit_feature_matrix(X_train, y_train, split_name="train"),
        "val": audit_feature_matrix(X_val, y_val, split_name="val"),
        "test": audit_feature_matrix(X_test, y_test, split_name="test"),
    }

    return PreparedDatasetSplits(
        source_dir=str(root),
        dataset_source=str(manifest.get("dataset_source") or manifest.get("dataset_identity") or "unknown"),
        byte_semantics=str(manifest.get("byte_semantics", "unknown")),
        schema_version=str(manifest.get("schema_version", SCHEMA_VERSION)),
        schema_hash=str(manifest.get("schema_hash", CANONICAL_SCHEMA_HASH)),
        X_train=X_train,
        y_train=y_train,
        X_val=X_val,
        y_val=y_val,
        X_test=X_test,
        y_test=y_test,
        manifest=manifest,
        audits=audits,
    )


def load_external_validation_csv(
    input_paths: str | Path | Sequence[str | Path],
    preprocessor_bundle_path: str | Path,
    dataset_profile: str = "auto",
    unsupported_window_policy: str = "mark_unsupported",
    max_rows: int | None = None,
    unknown_label_policy: str = "reject",
    chunk_size: int = 50_000,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, dict[str, Any]]:
    """Load an external validation CSV dataset using Krish's pipeline and a train-fitted preprocessor.

    Returns:
        (X_eval, y_normalized, y_original, report_dict)
    """
    ing_cfg = IngestionConfig(chunk_size=chunk_size, max_rows=max_rows, drop_duplicates=True)
    ingester = CSVIngestionEngine(dataset_profile=dataset_profile, config=ing_cfg)
    df_raw, ing_report, spec = ingester.ingest(input_paths)
    if df_raw.empty:
        raise ValueError(f"No rows ingested from external validation source: {input_paths}")

    normalizer = LabelNormalizer(
        dataset_profile=spec.name,
        unknown_label_policy=unknown_label_policy,
    )
    raw_labels = (
        df_raw["original_label"].tolist()
        if "original_label" in df_raw.columns
        else df_raw["label"].tolist()
    )
    norm_labels, keep_mask, lbl_report = normalizer.normalize_sequence(raw_labels)
    df_raw = df_raw.copy()
    df_raw["normalized_label"] = norm_labels
    df_raw["original_label"] = raw_labels
    df_raw = df_raw.loc[keep_mask].reset_index(drop=True)
    if df_raw.empty:
        raise ValueError("Zero rows remained after external label normalization.")

    feat_cfg = FeatureEngineeringConfig(unsupported_window_policy=unsupported_window_policy)  # type: ignore[arg-type]
    engineer = FeatureEngineer(config=feat_cfg)
    df_feat, feat_report = engineer.transform_dataset_frame(df_raw, spec)

    preprocessor = FlowPreprocessor.load(preprocessor_bundle_path, verify_checksum=True)
    X_eval, kept_idx, prep_report = preprocessor.transform_matrix(df_feat)
    y_norm = df_raw["normalized_label"].to_numpy(dtype=str)[kept_idx]
    y_orig = df_raw["original_label"].to_numpy(dtype=str)[kept_idx]

    report = {
        "dataset_source": spec.name,
        "byte_semantics": spec.byte_semantics,
        "unsupported_features": list(feat_report.unsupported_features),
        "window_feature_status": feat_report.window_feature_status,
        "ingestion_report": ing_report.to_dict(),
        "label_report": lbl_report.to_dict(),
        "feature_engineering_report": feat_report.to_dict(),
        "preprocessing_report": prep_report.to_dict(),
        "leakage_flagged_columns": audit_dataframe_leakage(list(df_raw.columns)),
    }
    return X_eval, y_norm, y_orig, report
