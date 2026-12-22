"""End-to-end orchestration layer for dataset preparation, live preprocessing, and monitoring."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import pandas as pd

from data_pipeline.config import PipelineConfig
from data_pipeline.data_validation import validate_canonical_matrix
from data_pipeline.dataset_splitting import DatasetSplitter
from data_pipeline.distribution_monitor import (
    DataQualityMonitor,
    MonitoringReport,
    ReferenceDistribution,
)
from data_pipeline.feature_engineering import FeatureEngineer
from data_pipeline.ingestion import CSVIngestionEngine
from data_pipeline.label_mapping import LabelNormalizer
from data_pipeline.ood_reference import build_ood_reference
from data_pipeline.preprocessing import FlowPreprocessor
from data_pipeline._schema_bridge import CANONICAL_CLASSES, CANONICAL_FEATURE_NAMES, CANONICAL_SCHEMA_HASH, SCHEMA_VERSION


@dataclass(frozen=True)
class PreparationSummary:
    """Summary artifact emitted after running ``DataPipeline.prepare_dataset()``."""

    output_dir: str
    dataset_source: str
    byte_semantics: str
    schema_version: str
    schema_hash: str
    manifest_path: str
    train_npz_path: str
    val_npz_path: str
    test_npz_path: str
    preprocessor_path: str
    reference_dist_path: str
    ood_stats_path: str
    split_sizes: dict[str, int]
    warnings: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "output_dir": self.output_dir,
            "dataset_source": self.dataset_source,
            "byte_semantics": self.byte_semantics,
            "schema_version": self.schema_version,
            "schema_hash": self.schema_hash,
            "manifest_path": self.manifest_path,
            "train_npz_path": self.train_npz_path,
            "val_npz_path": self.val_npz_path,
            "test_npz_path": self.test_npz_path,
            "preprocessor_path": self.preprocessor_path,
            "reference_dist_path": self.reference_dist_path,
            "ood_stats_path": self.ood_stats_path,
            "split_sizes": dict(self.split_sizes),
            "warnings": list(self.warnings),
        }


class DataPipeline:
    """High-level coordinator connecting ingestion, labels, features, splitting, preprocessing, monitoring & OOD."""

    def __init__(self, config: PipelineConfig | None = None) -> None:
        self.config = config or PipelineConfig()

    def prepare_dataset(
        self,
        input_paths: str | Path | Sequence[str | Path],
        output_dir: str | Path,
        save_csv: bool = False,
    ) -> PreparationSummary:
        """Execute full leak-free offline dataset preparation for Ayush's training handoff."""
        out_dir = Path(output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        warnings: list[str] = []

        # 1. Chunked CSV Ingestion
        ingester = CSVIngestionEngine(
            dataset_profile=self.config.dataset_profile,
            config=self.config.ingestion,
        )
        df_raw, ing_report, spec = ingester.ingest(input_paths)
        warnings.extend(ing_report.warnings)
        if df_raw.empty:
            raise ValueError(
                f"No usable rows remained after ingestion of {input_paths}. Warnings: {ing_report.warnings}"
            )

        # 2. Label Normalization (original label preserved)
        lbl_profile = (
            spec.name
            if self.config.label_mapping.dataset_profile == "auto"
            else self.config.label_mapping.dataset_profile
        )
        normalizer = LabelNormalizer(
            dataset_profile=lbl_profile,
            custom_mappings=self.config.label_mapping.custom_mappings,
            unknown_label_policy=self.config.label_mapping.unknown_label_policy,
        )
        if "original_label" in df_raw.columns:
            raw_labels = df_raw["original_label"].tolist()
        elif "label" in df_raw.columns:
            raw_labels = df_raw["label"].tolist()
        else:
            raise ValueError("Input dataset does not contain a label column.")

        norm_labels, keep_lbl_mask, lbl_report = normalizer.normalize_sequence(raw_labels)
        warnings.extend(lbl_report.warnings)
        df_raw = df_raw.copy()
        df_raw["normalized_label"] = norm_labels
        df_raw = df_raw.loc[keep_lbl_mask].reset_index(drop=True)
        if df_raw.empty:
            raise ValueError("Zero rows remained after label normalization.")

        # 3. Deterministic Feature Engineering
        engineer = FeatureEngineer(config=self.config.feature_engineering)
        df_feat, feat_report = engineer.transform_dataset_frame(df_raw, spec)
        warnings.extend(feat_report.warnings)
        df_feat["normalized_label"] = df_raw["normalized_label"].to_numpy()
        if "original_label" in df_raw.columns:
            df_feat["original_label"] = df_raw["original_label"].to_numpy()
        if "source_file" in df_raw.columns:
            df_feat["source_file"] = df_raw["source_file"].to_numpy()

        # Pre-split structural & quality diagnostic report (no fitting!)
        X_all = df_feat.loc[:, list(CANONICAL_FEATURE_NAMES)].to_numpy(dtype=np.float64)
        pre_val_report = validate_canonical_matrix(X_all, check_structural=True)

        # 4. Leak-Resistant Splitting (BEFORE any fitting!)
        splitter = DatasetSplitter(config=self.config.splitting)
        timestamps = df_feat["timestamp_utc"].tolist() if "timestamp_utc" in df_feat.columns else None
        groups = (
            df_feat[self.config.splitting.group_column].tolist()
            if self.config.splitting.group_column and self.config.splitting.group_column in df_feat.columns
            else (df_feat["src_ip"].tolist() if "src_ip" in df_feat.columns else None)
        )
        sessions = (
            df_feat[self.config.splitting.session_column].tolist()
            if self.config.splitting.session_column and self.config.splitting.session_column in df_feat.columns
            else (df_feat["source_file"].tolist() if "source_file" in df_feat.columns else None)
        )
        split_res = splitter.split(
            labels=df_feat["normalized_label"].tolist(),
            timestamps=timestamps,
            groups=groups,
            sessions=sessions,
        )
        warnings.extend(split_res.warnings)

        # 5. Train-ONLY Fitting of Preprocessor (zero leakage!)
        preprocessor = FlowPreprocessor(
            config=self.config.preprocessing,
            feature_config=self.config.feature_engineering,
        )
        X_tr_raw = X_all[split_res.train_indices]
        y_tr_all = df_feat["normalized_label"].to_numpy()[split_res.train_indices]

        preprocessor.fit(X_tr_raw)
        X_train, tr_kept, tr_prep_report = preprocessor.transform_matrix(X_tr_raw)
        y_train = y_tr_all[tr_kept]

        X_va_raw = X_all[split_res.val_indices]
        y_va_all = df_feat["normalized_label"].to_numpy()[split_res.val_indices]
        X_val, va_kept, va_prep_report = preprocessor.transform_matrix(X_va_raw)
        y_val = y_va_all[va_kept]

        X_te_raw = X_all[split_res.test_indices]
        y_te_all = df_feat["normalized_label"].to_numpy()[split_res.test_indices]
        X_test, te_kept, te_prep_report = preprocessor.transform_matrix(X_te_raw)
        y_test = y_te_all[te_kept]

        warnings.extend(tr_prep_report.warnings)

        # Save training-ready NumPy archives (compact, dtype-preserving, zero pandas overhead on load)
        def _save_split(name: str, X_s: np.ndarray, y_s: np.ndarray) -> Path:
            npz_path = out_dir / f"{name}.npz"
            class_to_id = {c: i for i, c in enumerate(CANONICAL_CLASSES)}
            y_ids = np.array([class_to_id.get(str(lbl), -1) for lbl in y_s], dtype=np.int64)
            np.savez_compressed(
                npz_path,
                X=X_s,
                y_label=np.asarray(y_s, dtype=str),
                y_id=y_ids,
                feature_names=np.asarray(CANONICAL_FEATURE_NAMES, dtype=str),
                schema_version=np.asarray([SCHEMA_VERSION], dtype=str),
                schema_hash=np.asarray([CANONICAL_SCHEMA_HASH], dtype=str),
            )
            if save_csv:
                df_s = pd.DataFrame(X_s, columns=list(CANONICAL_FEATURE_NAMES))
                df_s["label"] = y_s
                df_s.to_csv(out_dir / f"{name}.csv", index=False)
            return npz_path

        tr_path = _save_split("train", X_train, y_train)
        va_path = _save_split("val", X_val, y_val)
        te_path = _save_split("test", X_test, y_test)

        # 6. Persist fitted preprocessor bundle
        prep_path = preprocessor.save(out_dir / "preprocessor_bundle.json")

        # 7. Fit & persist training ReferenceDistribution for monitoring
        monitor = DataQualityMonitor(config=self.config.monitoring)
        tr_protos = (
            df_feat["protocol"].to_numpy()[split_res.train_indices][tr_kept].tolist()
            if "protocol" in df_feat.columns
            else None
        )
        ref_dist = monitor.fit_reference(X_train, protocols=tr_protos, dataset_source=spec.name)
        ref_path = ref_dist.save(out_dir / "reference_distribution.json")

        # 8. Fit & persist versioned OODReferenceStats artifact (Martin-compatible)
        ood_artifact = build_ood_reference(
            X_train=X_train,
            labels_train=y_train.tolist() if len(y_train) > 0 else None,
            config=self.config.ood,
            dataset_source=spec.name,
            byte_semantics=spec.byte_semantics,
        )
        ood_path, _ = ood_artifact.save(out_dir)

        # 9. Write comprehensive manifest JSON for Ayush & Martin
        manifest = {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "schema_version": SCHEMA_VERSION,
            "schema_hash": CANONICAL_SCHEMA_HASH,
            "feature_names": list(CANONICAL_FEATURE_NAMES),
            "canonical_classes": list(CANONICAL_CLASSES),
            "dataset_source": spec.name,
            "byte_semantics": spec.byte_semantics,
            "config": self.config.to_dict(),
            "ingestion_report": ing_report.to_dict(),
            "label_report": lbl_report.to_dict(),
            "feature_engineering_report": feat_report.to_dict(),
            "pre_split_validation_report": pre_val_report.to_dict(),
            "split_report": split_res.to_dict(),
            "preprocessing_reports": {
                "train": tr_prep_report.to_dict(),
                "val": va_prep_report.to_dict(),
                "test": te_prep_report.to_dict(),
            },
            "warnings": warnings,
        }
        manifest_path = out_dir / "dataset_manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        return PreparationSummary(
            output_dir=str(out_dir),
            dataset_source=spec.name,
            byte_semantics=spec.byte_semantics,
            schema_version=SCHEMA_VERSION,
            schema_hash=CANONICAL_SCHEMA_HASH,
            manifest_path=str(manifest_path),
            train_npz_path=str(tr_path),
            val_npz_path=str(va_path),
            test_npz_path=str(te_path),
            preprocessor_path=str(prep_path),
            reference_dist_path=str(ref_path),
            ood_stats_path=str(ood_path),
            split_sizes={"train": int(len(X_train)), "val": int(len(X_val)), "test": int(len(X_test))},
            warnings=warnings,
        )

    def monitor_incoming(
        self,
        incoming: np.ndarray | pd.DataFrame,
        reference_path: str | Path,
        protocols: Sequence[str] | None = None,
    ) -> MonitoringReport:
        """Evaluate incoming traffic against a saved ReferenceDistribution."""
        ref = ReferenceDistribution.load(reference_path)
        monitor = DataQualityMonitor(config=self.config.monitoring)
        return monitor.evaluate(incoming, ref, protocols=protocols)
