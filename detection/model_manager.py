"""Model lifecycle, calibration, OOD reference statistics, and bundle integrity manager."""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    f1_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedShuffleSplit
from xgboost import XGBClassifier

from detection.contracts import DecisionPolicy, ModelBundleMetadata, ModelValidationMetrics
from detection.schema import (
    CANONICAL_BYTE_SEMANTICS,
    CANONICAL_CLASSES,
    CANONICAL_FEATURE_NAMES,
    CANONICAL_SCHEMA_HASH,
    SCHEMA_VERSION,
    FeatureCompatibilityError,
    SchemaValidationError,
    build_canonical_feature_definition,
    validate_feature_matrix,
    verify_feature_definition_compatibility,
    verify_schema_compatibility,
)

logger = logging.getLogger(__name__)


class ModelIntegrityError(RuntimeError):
    """Raised when a model bundle is incomplete, missing, or fails SHA-256 verification."""


KNOWN_DATASET_LIMITATIONS: dict[str, Any] = {
    "cic_ids2017_botnet_f1": 0.0,
    "cic_ids2017_botnet_note": "BOTNET test F1=0.0000 in reported CIC-IDS2017 evaluation (temporal/session drift).",
    "cse_cic_ids2018_cross_dataset": {
        "binary_f1": 0.1121,
        "fpr": 0.2406,
        "note": "Poor cross-dataset generalization on CSE-CIC-IDS2018.",
    },
    "feature_28_psi": 11.54,
    "feature_28_note": "src_unique_dst_ports_window exhibits PSI=11.54 across offline single-flow CSV vs live rolling window.",
    "byte_semantics_mismatch": {
        "training_csv": "l4_payload_only",
        "live_collector": "l3_ip_total",
        "affected_features": 8,
    },
}


def _inspect_calibration_status(model: Any) -> dict[str, Any]:
    """Return runtime calibration metadata without concealing uncalibrated fallbacks."""
    extra = getattr(model, "netsentinel_calibration_info_", None)
    if isinstance(model, CalibratedClassifierCV):
        raw_cv = getattr(model, "cv", None)
        cv_val = (
            int(getattr(raw_cv, "n_splits"))
            if hasattr(raw_cv, "n_splits")
            else (raw_cv if (raw_cv is None or isinstance(raw_cv, (int, str, bool))) else str(raw_cv))
        )
        info: dict[str, Any] = {
            "calibrated": True,
            "method": getattr(model, "method", "unknown"),
            "cv": cv_val,
            "cv_shuffled": bool(getattr(raw_cv, "shuffle", False)),
            "n_calibrated_folds": len(getattr(model, "calibrated_classifiers_", [])),
        }
        if isinstance(extra, dict):
            info["fallback_used"] = bool(extra.get("fallback_used", False))
            if extra.get("fallback_reason"):
                info["fallback_reason"] = extra["fallback_reason"]
        return info
    info = {
        "calibrated": False,
        "method": "uncalibrated_fallback",
        "estimator_type": type(model).__name__,
    }
    if isinstance(extra, dict):
        info["requested_method"] = extra.get("requested_method")
        info["fallback_used"] = bool(extra.get("fallback_used", False))
        if extra.get("fallback_reason"):
            info["fallback_reason"] = extra["fallback_reason"]
    return info


@dataclass(frozen=True)
class TrainingConfig:
    """Hyperparameters for fitting the 5-model detection suite from canonical arrays."""

    random_state: int = 42
    n_estimators_rf: int = 120
    max_depth_rf: int | None = 16
    n_estimators_xgb: int = 120
    max_depth_xgb: int = 6
    learning_rate_xgb: float = 0.08
    calibration_method: str = "sigmoid"
    calibration_cv: int = 3
    isolation_contamination: float = 0.02
    n_jobs: int = 1


@dataclass(frozen=True)
class ClassOODProfile:
    """Robust location, scale, and quantile bounds for one training class."""

    medians: np.ndarray
    iqr_scales: np.ndarray
    lower_bounds: np.ndarray
    upper_bounds: np.ndarray

    @classmethod
    def fit(cls, X_class: np.ndarray) -> "ClassOODProfile":
        medians = np.median(X_class, axis=0)
        q25 = np.percentile(X_class, 25, axis=0)
        q75 = np.percentile(X_class, 75, axis=0)
        iqr = q75 - q25
        mad = np.median(np.abs(X_class - medians), axis=0) * 1.4826
        std = np.std(X_class, axis=0)

        # Fallback hierarchy prevents zero-division on sparse/binary protocol indicator features.
        scales = np.where(iqr > 1e-6, iqr, np.where(mad > 1e-6, mad, np.where(std > 1e-6, std, 1.0)))

        p01 = np.percentile(X_class, 1, axis=0)
        p99 = np.percentile(X_class, 99, axis=0)
        margin = 0.5 * scales
        return cls(
            medians=medians,
            iqr_scales=scales,
            lower_bounds=p01 - margin,
            upper_bounds=p99 + margin,
        )

    def score(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        z = np.abs(X - self.medians) / self.iqr_scales
        z_clipped = np.clip(z, 0.0, 50.0)
        rms_z = np.sqrt(np.mean(z_clipped**2, axis=1))
        top3_z = np.mean(np.sort(z_clipped, axis=1)[:, -3:], axis=1)
        ood_distance = 0.5 * rms_z + 0.5 * top3_z

        out_of_range = (X < self.lower_bounds) | (X > self.upper_bounds)
        out_of_range_ratio = np.mean(out_of_range, axis=1)
        return ood_distance, out_of_range_ratio

    def feature_z_scores(self, x_row: np.ndarray) -> np.ndarray:
        """Compute clipped robust per-feature deviation scores for a single row."""
        row = np.asarray(x_row, dtype=np.float64).reshape(-1)
        z = np.abs(row - self.medians) / self.iqr_scales
        return np.clip(z, 0.0, 50.0)

    def to_dict(self) -> dict[str, list[float]]:
        return {
            "medians": self.medians.tolist(),
            "iqr_scales": self.iqr_scales.tolist(),
            "lower_bounds": self.lower_bounds.tolist(),
            "upper_bounds": self.upper_bounds.tolist(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ClassOODProfile":
        n_features = len(CANONICAL_FEATURE_NAMES)
        medians = np.asarray(data["medians"], dtype=np.float64)
        iqr_scales = np.asarray(data["iqr_scales"], dtype=np.float64)
        lower_bounds = np.asarray(data["lower_bounds"], dtype=np.float64)
        upper_bounds = np.asarray(data["upper_bounds"], dtype=np.float64)
        for name, arr in (
            ("medians", medians),
            ("iqr_scales", iqr_scales),
            ("lower_bounds", lower_bounds),
            ("upper_bounds", upper_bounds),
        ):
            if arr.shape != (n_features,):
                raise SchemaValidationError(
                    f"OODReferenceStats '{name}' expected shape ({n_features},), got {arr.shape}."
                )
        return cls(
            medians=medians,
            iqr_scales=iqr_scales,
            lower_bounds=lower_bounds,
            upper_bounds=upper_bounds,
        )


@dataclass(frozen=True)
class OODReferenceStats:
    """Training-distribution reference profiles (per known class) for OOD checks.

    Measures each flow's distance to the *closest* known training distribution
    (normal or known attack class) so known attack families remain in-distribution
    while genuinely novel/unknown traffic is flagged as OOD.
    """

    class_profiles: dict[str, ClassOODProfile]

    @classmethod
    def fit(
        cls,
        X: np.ndarray,
        labels: Sequence[str] | None = None,
    ) -> "OODReferenceStats":
        """Fit robust per-class location, scale, and quantile bounds."""
        X_arr = validate_feature_matrix(X, check_bounds=False)
        if labels is None:
            return cls(class_profiles={"REFERENCE": ClassOODProfile.fit(X_arr)})

        y_arr = np.asarray([str(lbl) for lbl in labels])
        if len(y_arr) != X_arr.shape[0]:
            raise ValueError("Feature matrix and label lengths must match.")

        profiles: dict[str, ClassOODProfile] = {}
        for lbl in sorted(set(y_arr.tolist())):
            mask = y_arr == lbl
            if np.any(mask):
                profiles[lbl] = ClassOODProfile.fit(X_arr[mask])
        return cls(class_profiles=profiles)

    def score(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Return minimum (ood_distance, out_of_range_ratio) across all known classes."""
        distances: list[np.ndarray] = []
        oor_ratios: list[np.ndarray] = []
        for profile in self.class_profiles.values():
            dist, oor = profile.score(X)
            distances.append(dist)
            oor_ratios.append(oor)

        stacked_dist = np.stack(distances, axis=0)
        stacked_oor = np.stack(oor_ratios, axis=0)
        best_class_idx = np.argmin(stacked_dist, axis=0)
        row_idx = np.arange(X.shape[0])
        min_dist = stacked_dist[best_class_idx, row_idx]
        min_oor = stacked_oor[best_class_idx, row_idx]

        # Lightweight cross-feature structural invariant penalty so impossible combinations
        # (e.g., min packet len > max packet len, or packets > 0 with zero IP bytes) raise OOD score.
        inv_penalty = self._structural_invariant_penalty(X)
        return min_dist + inv_penalty, np.clip(min_oor + np.where(inv_penalty > 0.0, 0.1, 0.0), 0.0, 1.0)

    @staticmethod
    def _structural_invariant_penalty(X: np.ndarray) -> np.ndarray:
        """Return non-negative OOD penalty for cross-feature physical contradictions."""
        idx_map = {name: i for i, name in enumerate(CANONICAL_FEATURE_NAMES)}
        penalty = np.zeros(X.shape[0], dtype=np.float64)

        pkt_min = X[:, idx_map["packet_len_min"]]
        pkt_max = X[:, idx_map["packet_len_max"]]
        penalty += np.where((pkt_min > 0.0) & (pkt_max > 0.0) & (pkt_min > pkt_max + 1e-6), 6.0, 0.0)

        fwd_pkts = X[:, idx_map["total_fwd_packets"]]
        fwd_bytes = X[:, idx_map["total_fwd_bytes"]]
        penalty += np.where((fwd_pkts >= 5.0) & (fwd_bytes <= 0.0), 5.0, 0.0)

        bwd_pkts = X[:, idx_map["total_bwd_packets"]]
        bwd_bytes = X[:, idx_map["total_bwd_bytes"]]
        penalty += np.where((bwd_pkts >= 5.0) & (bwd_bytes <= 0.0), 5.0, 0.0)

        is_tcp = X[:, idx_map["is_tcp"]]
        tcp_flag_sum = (
            X[:, idx_map["syn_flag_ratio"]]
            + X[:, idx_map["ack_flag_ratio"]]
            + X[:, idx_map["fin_flag_ratio"]]
            + X[:, idx_map["rst_flag_ratio"]]
            + X[:, idx_map["psh_flag_ratio"]]
        )
        penalty += np.where((is_tcp < 0.5) & (tcp_flag_sum > 0.05), 5.0, 0.0)
        return penalty

    def top_deviating_features(
        self,
        x_row: np.ndarray,
        top_k: int = 5,
    ) -> list[tuple[str, float]]:
        """Return top-k (feature_name, z_deviation) relative to the closest known class profile."""
        row_2d = np.asarray(x_row, dtype=np.float64).reshape(1, -1)
        best_profile: ClassOODProfile | None = None
        best_dist = float("inf")
        for profile in self.class_profiles.values():
            dist_arr, _ = profile.score(row_2d)
            if float(dist_arr[0]) < best_dist:
                best_dist = float(dist_arr[0])
                best_profile = profile
        if best_profile is None:
            return []
        z_scores = best_profile.feature_z_scores(row_2d[0])
        ranked_indices = np.argsort(z_scores)[::-1]
        return [
            (CANONICAL_FEATURE_NAMES[int(idx)], float(z_scores[int(idx)]))
            for idx in ranked_indices[:top_k]
            if float(z_scores[int(idx)]) > 0.0
        ]

    def to_dict(self) -> dict[str, Any]:
        return {
            "class_profiles": {
                cls_name: profile.to_dict()
                for cls_name, profile in self.class_profiles.items()
            }
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "OODReferenceStats":
        if "class_profiles" in data:
            profiles = {
                cls_name: ClassOODProfile.from_dict(prof_dict)
                for cls_name, prof_dict in data["class_profiles"].items()
            }
            if not profiles:
                raise SchemaValidationError("OODReferenceStats 'class_profiles' cannot be empty.")
            return cls(class_profiles=profiles)
        # Backward compatibility for single-profile dict
        return cls(class_profiles={"REFERENCE": ClassOODProfile.from_dict(data)})


class IsolationForestDetector:
    """Wrapper around IsolationForest that normalizes raw scores against benign reference quantiles."""

    def __init__(
        self,
        estimator: IsolationForest,
        benign_median_raw: float,
        benign_p95_raw: float,
        benign_iqr_raw: float,
    ) -> None:
        self.estimator = estimator
        self.benign_median_raw = float(benign_median_raw)
        self.benign_p95_raw = float(benign_p95_raw)
        self.benign_iqr_raw = float(max(benign_iqr_raw, 1e-4))

    @classmethod
    def fit_on_benign(
        cls,
        X_benign: np.ndarray,
        contamination: float = 0.02,
        random_state: int = 42,
        n_jobs: int = 1,
    ) -> "IsolationForestDetector":
        iso = IsolationForest(
            n_estimators=150,
            contamination=contamination,
            random_state=random_state,
            n_jobs=n_jobs,
        )
        iso.fit(X_benign)
        # Negate decision_function so larger values indicate stronger novelty/anomaly.
        raw_benign = -iso.decision_function(X_benign)
        med = float(np.median(raw_benign))
        p95 = float(np.percentile(raw_benign, 95))
        q75 = float(np.percentile(raw_benign, 75))
        q25 = float(np.percentile(raw_benign, 25))
        iqr = max(q75 - q25, (p95 - med) / 1.645, 1e-4)
        return cls(iso, benign_median_raw=med, benign_p95_raw=p95, benign_iqr_raw=iqr)

    def predict_anomaly_scores(self, X: np.ndarray) -> np.ndarray:
        """Return normalized anomaly scores in [0, 1] where >=0.78 indicates strong novelty."""
        raw = -self.estimator.decision_function(X)
        # Center around benign p95 so typical inliers score < 0.5 and clear outliers approach 1.0.
        z = (raw - self.benign_p95_raw) / self.benign_iqr_raw
        normalized = 1.0 / (1.0 + np.exp(-1.1 * z))
        return np.clip(normalized, 0.0, 1.0)


@dataclass(frozen=True)
class RawModelPredictions:
    """Outputs produced by ModelManager across all 5 model families."""

    rf_binary_prob: np.ndarray
    xgb_binary_prob: np.ndarray
    rf_multiclass_probs: np.ndarray
    xgb_multiclass_probs: np.ndarray
    isolation_forest_score: np.ndarray
    ood_distance: np.ndarray
    ood_out_of_range_ratio: np.ndarray


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _compute_binary_ece(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    n_bins: int = 10,
) -> float:
    """Compute Expected Calibration Error (ECE) for binary probabilities in [0, 1]."""
    y_t = np.asarray(y_true, dtype=np.float64)
    y_p = np.clip(np.asarray(y_prob, dtype=np.float64), 0.0, 1.0)
    n = len(y_t)
    if n == 0:
        return 0.0
    bin_edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    for i in range(n_bins):
        lo, hi = bin_edges[i], bin_edges[i + 1]
        if i == n_bins - 1:
            mask = (y_p >= lo) & (y_p <= hi)
        else:
            mask = (y_p >= lo) & (y_p < hi)
        count = int(np.sum(mask))
        if count > 0:
            avg_conf = float(np.mean(y_p[mask]))
            avg_acc = float(np.mean(y_t[mask]))
            ece += (count / n) * abs(avg_acc - avg_conf)
    return float(np.clip(ece, 0.0, 1.0))


def _compute_multiclass_ece(
    y_true: np.ndarray,
    probs: np.ndarray,
    n_bins: int = 10,
) -> float:
    """Compute top-label Expected Calibration Error (ECE) for multiclass probabilities."""
    y_t = np.asarray(y_true, dtype=np.int64)
    p_mat = np.asarray(probs, dtype=np.float64)
    if len(y_t) == 0:
        return 0.0
    confidences = np.max(p_mat, axis=1)
    predictions = np.argmax(p_mat, axis=1)
    accuracies = (predictions == y_t).astype(np.float64)
    return _compute_binary_ece(accuracies, confidences, n_bins=n_bins)


def _align_multiclass_probs(
    probs: np.ndarray,
    model_classes: Sequence[Any],
    target_classes: Sequence[str] = CANONICAL_CLASSES,
) -> np.ndarray:
    """Align model predict_proba columns to CANONICAL_CLASSES order."""
    n_samples = probs.shape[0]
    aligned = np.zeros((n_samples, len(target_classes)), dtype=np.float64)
    class_to_idx = {str(cls_val): idx for idx, cls_val in enumerate(model_classes)}
    for target_idx, cls_name in enumerate(target_classes):
        if cls_name in class_to_idx:
            aligned[:, target_idx] = probs[:, class_to_idx[cls_name]]
        elif str(target_idx) in class_to_idx:
            aligned[:, target_idx] = probs[:, class_to_idx[str(target_idx)]]
    row_sums = aligned.sum(axis=1, keepdims=True)
    safe_sums = np.where(row_sums > 0.0, row_sums, 1.0)
    return aligned / safe_sums


def _unwrap_estimator(est: Any) -> Any:
    """Unwrap calibration / FrozenEstimator wrappers to expose underlying tree estimator."""
    cur = est
    for _ in range(4):
        if type(cur).__name__ == "FrozenEstimator" and hasattr(cur, "estimator"):
            cur = cur.estimator
            continue
        break
    return cur


def extract_tree_estimators(model: Any) -> list[Any]:
    """Extract underlying tree estimators from a CalibratedClassifierCV, FrozenEstimator, or direct estimator."""
    if isinstance(model, CalibratedClassifierCV):
        estimators = []
        for cal_clf in model.calibrated_classifiers_:
            estimators.append(_unwrap_estimator(cal_clf.estimator))
        return estimators
    return [_unwrap_estimator(model)]


class ModelManager:
    """Loads, validates, fits, and serves all 5 NetSentinel AI 2.0 detection models."""

    ARTIFACT_FILES: tuple[str, ...] = (
        "rf_binary.joblib",
        "xgb_binary.joblib",
        "rf_multiclass.joblib",
        "xgb_multiclass.joblib",
        "isolation_forest.joblib",
        "ood_stats.json",
    )

    def __init__(
        self,
        bundle_version: str,
        rf_binary: Any,
        xgb_binary: Any,
        rf_multiclass: Any,
        xgb_multiclass: Any,
        isolation_forest: IsolationForestDetector,
        ood_stats: OODReferenceStats,
        decision_policy: DecisionPolicy,
        validation_metrics: dict[str, ModelValidationMetrics] | None = None,
        classes: tuple[str, ...] = CANONICAL_CLASSES,
        xgb_multiclass_classes: tuple[str, ...] | None = None,
        rf_multiclass_classes: tuple[str, ...] | None = None,
        bundle_dir: str | Path | None = None,
        created_at_utc: str | None = None,
        calibration_status: dict[str, Any] | None = None,
        training_provenance: dict[str, Any] | None = None,
        preprocessing_metadata: dict[str, Any] | None = None,
        known_limitations: dict[str, Any] | None = None,
        byte_semantics: str | None = None,
        feature_definition: dict[str, Any] | None = None,
    ) -> None:
        self.bundle_version = bundle_version
        self.rf_binary = rf_binary
        self.xgb_binary = xgb_binary
        self.rf_multiclass = rf_multiclass
        self.xgb_multiclass = xgb_multiclass
        self.isolation_forest = isolation_forest
        self.ood_stats = ood_stats
        self.decision_policy = decision_policy
        self.validation_metrics = validation_metrics or {}
        self.classes = classes
        self.xgb_multiclass_classes = xgb_multiclass_classes
        self.rf_multiclass_classes = rf_multiclass_classes
        self.bundle_dir = str(bundle_dir) if bundle_dir is not None else None
        self.created_at_utc = created_at_utc
        self.calibration_status = calibration_status or {
            "rf_binary": _inspect_calibration_status(rf_binary),
            "xgb_binary": _inspect_calibration_status(xgb_binary),
            "rf_multiclass": _inspect_calibration_status(rf_multiclass),
            "xgb_multiclass": _inspect_calibration_status(xgb_multiclass),
        }
        self.training_provenance = training_provenance or {}
        self.preprocessing_metadata = preprocessing_metadata
        self.known_limitations = dict(known_limitations) if known_limitations is not None else dict(KNOWN_DATASET_LIMITATIONS)
        resolved_bs = byte_semantics or self.training_provenance.get("byte_semantics") or (
            feature_definition.get("byte_semantics") if isinstance(feature_definition, dict) else None
        ) or "unknown"
        self.byte_semantics = str(resolved_bs)
        if feature_definition is not None:
            self.feature_definition = dict(feature_definition)
        else:
            prep_scaling = "none"
            if self.preprocessing_metadata:
                payload = self.preprocessing_metadata.get("payload", self.preprocessing_metadata)
                if isinstance(payload, dict) and isinstance(payload.get("config"), dict):
                    prep_scaling = str(payload["config"].get("scaling_strategy", "none"))
            self.feature_definition = build_canonical_feature_definition(
                byte_semantics=self.byte_semantics,
                feature_source=str(self.training_provenance.get("dataset_source") or "unknown"),
                scaling_strategy=prep_scaling,
            )

    def get_bundle_metadata(self) -> ModelBundleMetadata:
        """Return typed metadata covering provenance, calibration, preprocessing, and limitations."""
        prep_cfg = None
        if self.preprocessing_metadata:
            payload = self.preprocessing_metadata.get("payload", self.preprocessing_metadata)
            if isinstance(payload, dict):
                prep_cfg = payload.get("config")
        return ModelBundleMetadata(
            bundle_dir=self.bundle_dir,
            bundle_version=self.bundle_version,
            created_at_utc=self.created_at_utc,
            schema_version=SCHEMA_VERSION,
            schema_hash=CANONICAL_SCHEMA_HASH,
            classes=tuple(self.classes),
            calibration_status=dict(self.calibration_status),
            training_provenance=dict(self.training_provenance),
            has_preprocessing_bundle=self.preprocessing_metadata is not None,
            preprocessing_config=prep_cfg,
            byte_semantics=self.byte_semantics,
            feature_definition=dict(self.feature_definition),
            known_limitations=dict(self.known_limitations),
            validation_metrics=dict(self.validation_metrics),
            decision_policy=self.decision_policy.model_dump(),
            selection_decision=getattr(self, "selection_decision", None),
        )

    def load_preprocessor(self) -> Any | None:
        """Instantiate compatible FlowPreprocessor from companion bundle metadata if present."""
        if not self.bundle_dir:
            return None
        prep_path = Path(self.bundle_dir) / "preprocessing_metadata.json"
        if not prep_path.is_file():
            return None
        from data_pipeline.preprocessing import FlowPreprocessor

        return FlowPreprocessor.load(prep_path, verify_checksum=True)

    @classmethod
    def fit_from_canonical(
        cls,
        X: np.ndarray,
        y_multiclass: Sequence[str],
        bundle_version: str = "2.0.0-synthetic",
        config: TrainingConfig | None = None,
        decision_policy: DecisionPolicy | None = None,
        validation_fraction: float = 0.2,
    ) -> "ModelManager":
        """Train and calibrate all 5 models on canonical feature data.

        Intended for reproducible validation, testing, and model bundle generation.
        """
        cfg = config or TrainingConfig()
        X_valid = validate_feature_matrix(X, check_bounds=True)
        y_str = np.asarray([str(label) for label in y_multiclass])
        if len(y_str) != X_valid.shape[0]:
            raise ValueError("Feature matrix row count and label count must match.")

        class_to_id = {name: idx for idx, name in enumerate(CANONICAL_CLASSES)}
        unknown_labels = sorted({lbl for lbl in y_str if lbl not in class_to_id})
        if unknown_labels:
            raise SchemaValidationError(f"Unknown class labels: {unknown_labels}")

        y_multi_int = np.asarray([class_to_id[lbl] for lbl in y_str], dtype=np.int64)
        y_bin_int = (y_multi_int != class_to_id["NORMAL"]).astype(np.int64)

        # Check that training data contains at least 2 distinct classes for binary and multiclass
        present_multi_classes = sorted(set(y_multi_int.tolist()))
        if len(present_multi_classes) < 2:
            raise ValueError(f"Training data must contain at least 2 distinct classes, found {present_multi_classes}.")

        splitter = StratifiedShuffleSplit(
            n_splits=1, test_size=validation_fraction, random_state=cfg.random_state
        )
        train_idx, val_idx = next(splitter.split(X_valid, y_multi_int))
        X_train, X_val = X_valid[train_idx], X_valid[val_idx]
        y_bin_train, y_bin_val = y_bin_int[train_idx], y_bin_int[val_idx]
        y_multi_train, y_multi_val = y_multi_int[train_idx], y_multi_int[val_idx]

        # Determine safe CV folds given minority class support.
        _, class_counts = np.unique(y_multi_train, return_counts=True)
        safe_cv = max(2, min(cfg.calibration_cv, int(np.min(class_counts))))

        rf_bin_base = RandomForestClassifier(
            n_estimators=cfg.n_estimators_rf,
            max_depth=cfg.max_depth_rf,
            class_weight="balanced_subsample",
            random_state=cfg.random_state,
            n_jobs=cfg.n_jobs,
        )
        rf_binary = CalibratedClassifierCV(
            estimator=rf_bin_base, method=cfg.calibration_method, cv=safe_cv
        )
        rf_binary.fit(X_train, y_bin_train)

        n_pos = int(np.sum(y_bin_train == 1))
        n_neg = int(np.sum(y_bin_train == 0))
        scale_pos = float(n_neg / max(n_pos, 1))
        xgb_bin_base = XGBClassifier(
            n_estimators=cfg.n_estimators_xgb,
            max_depth=cfg.max_depth_xgb,
            learning_rate=cfg.learning_rate_xgb,
            subsample=0.85,
            colsample_bytree=0.85,
            scale_pos_weight=scale_pos,
            eval_metric="logloss",
            random_state=cfg.random_state,
            n_jobs=cfg.n_jobs,
        )
        xgb_binary = CalibratedClassifierCV(
            estimator=xgb_bin_base, method=cfg.calibration_method, cv=safe_cv
        )
        xgb_binary.fit(X_train, y_bin_train)

        rf_multi_base = RandomForestClassifier(
            n_estimators=cfg.n_estimators_rf,
            max_depth=cfg.max_depth_rf,
            class_weight="balanced_subsample",
            random_state=cfg.random_state + 1,
            n_jobs=cfg.n_jobs,
        )
        rf_multiclass = CalibratedClassifierCV(
            estimator=rf_multi_base, method=cfg.calibration_method, cv=safe_cv
        )
        rf_multiclass.fit(X_train, y_multi_train)

        # Remap present multiclass IDs to contiguous 0..K-1 so XGBoost succeeds even when
        # a training split omits one or more canonical attack classes.
        present_train_ids = sorted(int(c) for c in np.unique(y_multi_train))
        present_class_names = tuple(CANONICAL_CLASSES[c] for c in present_train_ids)
        canonical_to_contig = {orig_id: contig_id for contig_id, orig_id in enumerate(present_train_ids)}
        y_multi_train_contig = np.asarray([canonical_to_contig[int(c)] for c in y_multi_train], dtype=np.int64)

        n_present_classes = len(present_train_ids)
        xgb_multi_base = XGBClassifier(
            n_estimators=cfg.n_estimators_xgb,
            max_depth=cfg.max_depth_xgb,
            learning_rate=cfg.learning_rate_xgb,
            subsample=0.85,
            colsample_bytree=0.85,
            objective="multi:softprob" if n_present_classes > 2 else "binary:logistic",
            num_class=n_present_classes if n_present_classes > 2 else None,
            eval_metric="mlogloss" if n_present_classes > 2 else "logloss",
            random_state=cfg.random_state + 1,
            n_jobs=cfg.n_jobs,
        )
        xgb_multiclass = CalibratedClassifierCV(
            estimator=xgb_multi_base, method=cfg.calibration_method, cv=safe_cv
        )
        xgb_multiclass.fit(X_train, y_multi_train_contig)

        # Unsupervised Isolation Forest and OOD statistics use ONLY normal/benign flows.
        benign_mask_train = y_bin_train == 0
        if not np.any(benign_mask_train):
            raise ValueError("Training set must include NORMAL flows for baseline/OOD fitting.")
        X_benign_train = X_train[benign_mask_train]
        isolation_forest = IsolationForestDetector.fit_on_benign(
            X_benign_train,
            contamination=cfg.isolation_contamination,
            random_state=cfg.random_state,
            n_jobs=cfg.n_jobs,
        )
        y_train_labels = [CANONICAL_CLASSES[int(idx)] for idx in y_multi_train]
        ood_stats = OODReferenceStats.fit(X_train, labels=y_train_labels)

        # Compute held-out validation metrics to inform non-blind policy weights.
        metrics = cls._compute_validation_metrics(
            X_val=X_val,
            y_bin_val=y_bin_val,
            y_multi_val=y_multi_val,
            rf_binary=rf_binary,
            xgb_binary=xgb_binary,
            rf_multiclass=rf_multiclass,
            xgb_multiclass=xgb_multiclass,
            rf_multiclass_classes=present_class_names,
            xgb_multiclass_classes=present_class_names,
        )

        if decision_policy is None:
            # Derive initial performance-weighted weights from validated PR-AUC & macro-F1.
            rf_b_score = max(metrics["rf_binary"].pr_auc * (1.0 - metrics["rf_binary"].brier_score), 0.01)
            xgb_b_score = max(metrics["xgb_binary"].pr_auc * (1.0 - metrics["xgb_binary"].brier_score), 0.01)
            rf_m_score = max(metrics["rf_multiclass"].f1_macro, 0.01)
            xgb_m_score = max(metrics["xgb_multiclass"].f1_macro, 0.01)
            decision_policy = DecisionPolicy(
                rf_binary_weight=round(rf_b_score / (rf_b_score + xgb_b_score), 4),
                xgb_binary_weight=round(xgb_b_score / (rf_b_score + xgb_b_score), 4),
                rf_multiclass_weight=round(rf_m_score / (rf_m_score + xgb_m_score), 4),
                xgb_multiclass_weight=round(xgb_m_score / (rf_m_score + xgb_m_score), 4),
            )

        return cls(
            bundle_version=bundle_version,
            rf_binary=rf_binary,
            xgb_binary=xgb_binary,
            rf_multiclass=rf_multiclass,
            xgb_multiclass=xgb_multiclass,
            isolation_forest=isolation_forest,
            ood_stats=ood_stats,
            decision_policy=decision_policy,
            validation_metrics=metrics,
            classes=CANONICAL_CLASSES,
            xgb_multiclass_classes=present_class_names,
            rf_multiclass_classes=present_class_names,
        )

    @staticmethod
    def _compute_validation_metrics(
        X_val: np.ndarray,
        y_bin_val: np.ndarray,
        y_multi_val: np.ndarray,
        rf_binary: Any,
        xgb_binary: Any,
        rf_multiclass: Any,
        xgb_multiclass: Any,
        rf_multiclass_classes: Sequence[str] | None = None,
        xgb_multiclass_classes: Sequence[str] | None = None,
    ) -> dict[str, ModelValidationMetrics]:
        metrics: dict[str, ModelValidationMetrics] = {}

        for name, model in (("rf_binary", rf_binary), ("xgb_binary", xgb_binary)):
            probs = model.predict_proba(X_val)[:, 1]
            preds = (probs >= 0.5).astype(np.int64)
            ece = _compute_binary_ece(y_bin_val, probs)
            metrics[name] = ModelValidationMetrics(
                model_name=name,
                pr_auc=float(average_precision_score(y_bin_val, probs)),
                roc_auc=float(roc_auc_score(y_bin_val, probs)),
                f1_macro=float(f1_score(y_bin_val, preds, average="macro")),
                brier_score=float(brier_score_loss(y_bin_val, probs)),
                expected_calibration_error=round(ece, 6),
                notes="Held-out stratified validation split from fit_from_canonical.",
            )

        present_val_ids = sorted(int(c) for c in np.unique(y_multi_val))
        for name, model, model_cls_names in (
            ("rf_multiclass", rf_multiclass, rf_multiclass_classes),
            ("xgb_multiclass", xgb_multiclass, xgb_multiclass_classes),
        ):
            raw_probs = np.asarray(model.predict_proba(X_val), dtype=np.float64)
            if model_cls_names is not None and len(model_cls_names) == raw_probs.shape[1]:
                aligned_probs = _align_multiclass_probs(raw_probs, model_cls_names, CANONICAL_CLASSES)
            else:
                inferred = [CANONICAL_CLASSES[int(c)] if str(c).isdigit() else str(c) for c in model.classes_]
                aligned_probs = _align_multiclass_probs(raw_probs, inferred, CANONICAL_CLASSES)

            preds = np.argmax(aligned_probs, axis=1)
            one_hot = np.eye(len(CANONICAL_CLASSES))[y_multi_val]
            brier_multi = float(np.mean(np.sum((aligned_probs - one_hot) ** 2, axis=1)))
            ece_multi = _compute_multiclass_ece(y_multi_val, aligned_probs)

            # Restrict macro PR-AUC / ROC-AUC to classes actually present in y_multi_val
            one_hot_present = one_hot[:, present_val_ids]
            probs_present = aligned_probs[:, present_val_ids]
            pr_auc_val = float(average_precision_score(one_hot_present, probs_present, average="macro"))
            if len(present_val_ids) == 2:
                roc_auc_val = float(roc_auc_score(one_hot_present[:, 1], probs_present[:, 1]))
            else:
                roc_auc_val = float(roc_auc_score(one_hot_present, probs_present, average="macro", multi_class="ovr"))

            metrics[name] = ModelValidationMetrics(
                model_name=name,
                pr_auc=pr_auc_val,
                roc_auc=roc_auc_val,
                f1_macro=float(f1_score(y_multi_val, preds, average="macro")),
                brier_score=min(1.0, brier_multi / 2.0),
                expected_calibration_error=round(ece_multi, 6),
                notes="Held-out stratified validation split from fit_from_canonical.",
            )

        return metrics

    def update_decision_policy(self, policy: DecisionPolicy) -> None:
        """Replace active DecisionPolicy (typically supplied by Ayush's optimizer)."""
        self.decision_policy = policy

    def predict_raw(self, X: np.ndarray, check_bounds: bool = False) -> RawModelPredictions:
        """Run inference across all 5 model families plus OOD reference distance.

        By default check_bounds=False allows robust evaluation of sanitized float64 arrays
        while per-row validity is tracked independently by DetectionEngine.
        """
        X_valid = validate_feature_matrix(X, check_bounds=check_bounds)
        rf_bin = np.asarray(self.rf_binary.predict_proba(X_valid)[:, 1], dtype=np.float64)
        xgb_bin = np.asarray(self.xgb_binary.predict_proba(X_valid)[:, 1], dtype=np.float64)

        rf_multi_raw = np.asarray(self.rf_multiclass.predict_proba(X_valid), dtype=np.float64)
        xgb_multi_raw = np.asarray(self.xgb_multiclass.predict_proba(X_valid), dtype=np.float64)

        if self.rf_multiclass_classes is not None and len(self.rf_multiclass_classes) == rf_multi_raw.shape[1]:
            rf_classes = list(self.rf_multiclass_classes)
        else:
            rf_classes = [self.classes[int(c)] if str(c).isdigit() else str(c) for c in self.rf_multiclass.classes_]

        if self.xgb_multiclass_classes is not None and len(self.xgb_multiclass_classes) == xgb_multi_raw.shape[1]:
            xgb_classes = list(self.xgb_multiclass_classes)
        else:
            xgb_classes = [self.classes[int(c)] if str(c).isdigit() else str(c) for c in self.xgb_multiclass.classes_]

        rf_multi = _align_multiclass_probs(rf_multi_raw, rf_classes, self.classes)
        xgb_multi = _align_multiclass_probs(xgb_multi_raw, xgb_classes, self.classes)

        iso_scores = self.isolation_forest.predict_anomaly_scores(X_valid)
        ood_distance, ood_out_of_range = self.ood_stats.score(X_valid)

        return RawModelPredictions(
            rf_binary_prob=np.clip(rf_bin, 0.0, 1.0),
            xgb_binary_prob=np.clip(xgb_bin, 0.0, 1.0),
            rf_multiclass_probs=rf_multi,
            xgb_multiclass_probs=xgb_multi,
            isolation_forest_score=iso_scores,
            ood_distance=ood_distance,
            ood_out_of_range_ratio=ood_out_of_range,
        )

    def save_bundle(self, bundle_dir: str | Path) -> Path:
        """Persist models, OOD stats, policy, and SHA-256 manifest to disk."""
        target_dir = Path(bundle_dir)
        target_dir.mkdir(parents=True, exist_ok=True)

        joblib.dump(self.rf_binary, target_dir / "rf_binary.joblib", compress=3)
        joblib.dump(self.xgb_binary, target_dir / "xgb_binary.joblib", compress=3)
        joblib.dump(self.rf_multiclass, target_dir / "rf_multiclass.joblib", compress=3)
        joblib.dump(self.xgb_multiclass, target_dir / "xgb_multiclass.joblib", compress=3)
        joblib.dump(self.isolation_forest, target_dir / "isolation_forest.joblib", compress=3)

        ood_path = target_dir / "ood_stats.json"
        ood_path.write_text(json.dumps(self.ood_stats.to_dict(), indent=2), encoding="utf-8")

        checksums = {
            filename: _sha256_file(target_dir / filename)
            for filename in self.ARTIFACT_FILES
        }

        feature_def = dict(self.feature_definition) if self.feature_definition else build_canonical_feature_definition(
            byte_semantics=self.byte_semantics,
            feature_source=str(self.training_provenance.get("dataset_source") or "unknown"),
        )
        manifest = {
            "bundle_version": self.bundle_version,
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "schema_version": SCHEMA_VERSION,
            "schema_hash": CANONICAL_SCHEMA_HASH,
            "feature_names": list(CANONICAL_FEATURE_NAMES),
            "classes": list(self.classes),
            "rf_multiclass_classes": list(self.rf_multiclass_classes) if self.rf_multiclass_classes is not None else list(self.classes),
            "xgb_multiclass_classes": list(self.xgb_multiclass_classes) if self.xgb_multiclass_classes is not None else list(self.classes),
            "byte_semantics": self.byte_semantics,
            "feature_definition": feature_def,
            "calibration_status": self.calibration_status,
            "dataset_provenance": dict(self.training_provenance),
            "decision_policy": self.decision_policy.model_dump(mode="json"),
            "validation_metrics": {
                k: v.model_dump(mode="json") for k, v in self.validation_metrics.items()
            },
            "sha256_checksums": checksums,
        }
        (target_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2), encoding="utf-8"
        )
        return target_dir

    @classmethod
    def load_bundle(
        cls,
        bundle_dir: str | Path,
        verify_checksums: bool = True,
        *,
        expected_byte_semantics: str | None = None,
        strict_feature_parity: bool = False,
    ) -> "ModelManager":
        """Load and integrity-verify a saved model bundle from disk."""
        source_dir = Path(bundle_dir)
        manifest_path = source_dir / "manifest.json"
        if not manifest_path.is_file():
            raise ModelIntegrityError(f"Missing manifest.json in bundle directory: {source_dir}")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        verify_schema_compatibility(
            manifest.get("schema_version", ""),
            manifest.get("schema_hash", ""),
        )
        manifest_features = manifest.get("feature_names")
        if manifest_features is not None and tuple(manifest_features) != CANONICAL_FEATURE_NAMES:
            raise SchemaValidationError(
                f"Bundle manifest feature_names mismatch in {source_dir}: expected canonical 28-feature order."
            )
        manifest_classes = manifest.get("classes")
        if manifest_classes is not None and tuple(manifest_classes) != CANONICAL_CLASSES:
            raise SchemaValidationError(
                f"Bundle manifest classes mismatch in {source_dir}: expected {list(CANONICAL_CLASSES)}, got {manifest_classes}."
            )
        verify_feature_definition_compatibility(
            manifest.get("feature_definition"),
            manifest_byte_semantics=manifest.get("byte_semantics"),
            expected_byte_semantics=None,
            strict=False,
        )

        checksums = manifest.get("sha256_checksums", {})
        for filename in cls.ARTIFACT_FILES:
            artifact_path = source_dir / filename
            if not artifact_path.is_file():
                raise ModelIntegrityError(f"Missing artifact '{filename}' in {source_dir}")
            if verify_checksums:
                expected = checksums.get(filename)
                actual = _sha256_file(artifact_path)
                if not expected or actual != expected:
                    raise ModelIntegrityError(
                        f"SHA-256 verification failed for '{filename}': "
                        f"expected={expected}, actual={actual}"
                    )

        ood_data = json.loads((source_dir / "ood_stats.json").read_text(encoding="utf-8"))
        ood_stats = OODReferenceStats.from_dict(ood_data)
        policy = DecisionPolicy.model_validate(manifest["decision_policy"])
        metrics = {
            k: ModelValidationMetrics.model_validate(v)
            for k, v in manifest.get("validation_metrics", {}).items()
        }

        try:
            rf_binary = joblib.load(source_dir / "rf_binary.joblib")
            xgb_binary = joblib.load(source_dir / "xgb_binary.joblib")
            rf_multiclass = joblib.load(source_dir / "rf_multiclass.joblib")
            xgb_multiclass = joblib.load(source_dir / "xgb_multiclass.joblib")
            isolation_forest = joblib.load(source_dir / "isolation_forest.joblib")
        except Exception as exc:
            raise ModelIntegrityError(f"Failed to deserialize model artifact from {source_dir}: {exc}") from exc

        prep_meta: dict[str, Any] | None = None
        prep_path = source_dir / "preprocessing_metadata.json"
        if prep_path.is_file():
            try:
                prep_raw = json.loads(prep_path.read_text(encoding="utf-8"))
                if isinstance(prep_raw, dict) and "payload" in prep_raw and "sha256" in prep_raw:
                    from data_pipeline.preprocessing import FlowPreprocessor

                    FlowPreprocessor.load(prep_path, verify_checksum=verify_checksums)
                else:
                    prep_payload = prep_raw.get("payload", prep_raw)
                    if isinstance(prep_payload, dict) and "schema_version" in prep_payload and "schema_hash" in prep_payload:
                        verify_schema_compatibility(
                            prep_payload["schema_version"], prep_payload["schema_hash"]
                        )
                prep_meta = prep_raw
            except Exception as exc:
                raise ModelIntegrityError(f"Invalid preprocessing_metadata.json in {source_dir}: {exc}") from exc

        provenance: dict[str, Any] = dict(manifest.get("dataset_provenance") or {})
        provenance.setdefault("manifest_created_at_utc", manifest.get("created_at_utc"))
        provenance.setdefault("feature_count", len(manifest_features or CANONICAL_FEATURE_NAMES))
        for meta_filename in ("training_summary.json", "training_metadata.json", "run_summary.json"):
            meta_path = source_dir / meta_filename
            if meta_path.is_file():
                try:
                    meta_data = json.loads(meta_path.read_text(encoding="utf-8"))
                    for key in ("dataset_source", "byte_semantics", "generated_at_utc", "trained_metadata", "calibration_results"):
                        if key in meta_data and key not in provenance:
                            provenance[key] = meta_data[key]
                except Exception as exc:
                    logger.warning("Failed to parse optional %s in %s: %s", meta_filename, source_dir, exc)

        resolved_bs = verify_feature_definition_compatibility(
            manifest.get("feature_definition"),
            manifest_byte_semantics=manifest.get("byte_semantics") or provenance.get("byte_semantics"),
            expected_byte_semantics=expected_byte_semantics,
            strict=strict_feature_parity,
        )
        provenance.setdefault("byte_semantics", resolved_bs)
        raw_fd = manifest.get("feature_definition")
        resolved_fd = (
            dict(raw_fd)
            if isinstance(raw_fd, dict)
            else build_canonical_feature_definition(
                byte_semantics=resolved_bs,
                feature_source=str(provenance.get("dataset_source") or "unknown"),
            )
        )

        rf_cls_raw = manifest.get("rf_multiclass_classes")
        xgb_cls_raw = manifest.get("xgb_multiclass_classes")
        cal_status: dict[str, Any] = {
            "rf_binary": _inspect_calibration_status(rf_binary),
            "xgb_binary": _inspect_calibration_status(xgb_binary),
            "rf_multiclass": _inspect_calibration_status(rf_multiclass),
            "xgb_multiclass": _inspect_calibration_status(xgb_multiclass),
        }
        cal_report_path = source_dir / "calibration_report.json"
        if cal_report_path.is_file():
            try:
                cal_report = json.loads(cal_report_path.read_text(encoding="utf-8"))
                for slot_name in ("rf_binary", "xgb_binary", "rf_multiclass", "xgb_multiclass"):
                    if slot_name in cal_report and isinstance(cal_report[slot_name], dict):
                        cal_status[slot_name]["report"] = {
                            "selected_method": cal_report[slot_name].get("selected_method"),
                            "is_calibrated": cal_report[slot_name].get("is_calibrated"),
                            "fallback_used": cal_report[slot_name].get("fallback_used"),
                            "fallback_reason": cal_report[slot_name].get("fallback_reason"),
                        }
            except Exception as exc:
                logger.warning("Failed to parse optional calibration_report.json in %s: %s", source_dir, exc)

        uncalibrated_slots = [
            slot_name
            for slot_name in ("rf_binary", "xgb_binary", "rf_multiclass", "xgb_multiclass")
            if not cal_status[slot_name].get("calibrated", False)
        ]
        provenance["all_supervised_calibrated"] = len(uncalibrated_slots) == 0
        if uncalibrated_slots:
            provenance["uncalibrated_slots"] = uncalibrated_slots
        else:
            provenance.pop("uncalibrated_slots", None)

        return cls(
            bundle_version=str(manifest["bundle_version"]),
            rf_binary=rf_binary,
            xgb_binary=xgb_binary,
            rf_multiclass=rf_multiclass,
            xgb_multiclass=xgb_multiclass,
            isolation_forest=isolation_forest,
            ood_stats=ood_stats,
            decision_policy=policy,
            validation_metrics=metrics,
            classes=tuple(manifest.get("classes", CANONICAL_CLASSES)),
            rf_multiclass_classes=tuple(rf_cls_raw) if rf_cls_raw is not None else None,
            xgb_multiclass_classes=tuple(xgb_cls_raw) if xgb_cls_raw is not None else None,
            bundle_dir=source_dir,
            created_at_utc=manifest.get("created_at_utc"),
            calibration_status=cal_status,
            training_provenance=provenance,
            preprocessing_metadata=prep_meta,
            known_limitations=dict(KNOWN_DATASET_LIMITATIONS),
            byte_semantics=resolved_bs,
            feature_definition=resolved_fd,
        )

    @classmethod
    def inspect_bundle_manifest(cls, bundle_dir: str | Path) -> dict[str, Any]:
        """Inspect a candidate bundle manifest cleanly without mutating or failing if invalid."""
        bdir = Path(bundle_dir)
        manifest_path = bdir / "manifest.json"
        if not manifest_path.is_file():
            return {
                "profile_id": bdir.name,
                "bundle_dir": str(bdir),
                "bundle_version": "unavailable",
                "schema_version": None,
                "schema_hash": None,
                "compatible": False,
                "error": f"Missing manifest.json in {bdir}",
            }
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            ver = str(manifest.get("bundle_version", "unknown"))
            sv = str(manifest.get("schema_version", ""))
            sh = str(manifest.get("schema_hash", ""))
            bs = str(manifest.get("byte_semantics", "unknown"))
            pol = manifest.get("decision_policy") if isinstance(manifest.get("decision_policy"), dict) else {}
            verify_schema_compatibility(sv, sh)
            missing_files = [f for f in cls.ARTIFACT_FILES if not (bdir / f).is_file()]
            if missing_files:
                return {
                    "profile_id": bdir.name,
                    "bundle_dir": str(bdir),
                    "bundle_version": ver,
                    "schema_version": sv,
                    "schema_hash": sh,
                    "byte_semantics": bs,
                    "policy_version": pol.get("policy_version"),
                    "compatible": False,
                    "error": f"Missing artifact file(s): {missing_files}",
                }
            return {
                "profile_id": bdir.name,
                "bundle_dir": str(bdir),
                "bundle_version": ver,
                "schema_version": sv,
                "schema_hash": sh,
                "byte_semantics": bs,
                "policy_version": pol.get("policy_version"),
                "attack_threshold": pol.get("attack_threshold"),
                "multiclass_attack_threshold": pol.get("multiclass_attack_threshold"),
                "review_threshold": pol.get("review_threshold"),
                "calibration_status": manifest.get("calibration_status", {}),
                "compatible": True,
                "error": None,
            }
        except Exception as exc:
            return {
                "profile_id": bdir.name,
                "bundle_dir": str(bdir),
                "bundle_version": "incompatible",
                "compatible": False,
                "error": str(exc),
            }

    @classmethod
    def discover_bundles(
        cls,
        search_roots: Sequence[str | Path] = ("models/v2", "models"),
    ) -> list[Path]:
        """Discover candidate bundle directories containing a manifest.json deterministically."""
        found: list[Path] = []
        seen: set[Path] = set()
        preferred_order = ("candidate_003", "candidate_002", "candidate_001")

        for root in search_roots:
            root_path = Path(root)
            if not root_path.exists():
                continue
            if (root_path / "manifest.json").is_file():
                res = root_path.resolve()
                if res not in seen:
                    seen.add(res)
                    found.append(root_path)
            if root_path.is_dir():
                subdirs = [p for p in root_path.iterdir() if p.is_dir()]
                # Put known preferred candidates first, then descending alphabetical order
                subdirs.sort(
                    key=lambda p: (
                        0 if p.name in preferred_order else 1,
                        preferred_order.index(p.name) if p.name in preferred_order else 0,
                        p.name,
                    )
                )
                for sub in subdirs:
                    if (sub / "manifest.json").is_file():
                        res = sub.resolve()
                        if res not in seen:
                            seen.add(res)
                            found.append(sub)
        return found

    @classmethod
    def load_preferred_bundle(
        cls,
        search_roots: Sequence[str | Path] = ("models/v2", "models"),
        verify_checksums: bool = True,
        *,
        expected_byte_semantics: str | None = None,
        strict_feature_parity: bool = False,
    ) -> "ModelManager":
        """Discover and load the highest-priority valid bundle across search roots."""
        candidates = cls.discover_bundles(search_roots=search_roots)
        if not candidates:
            raise ModelIntegrityError(
                f"No model bundles containing manifest.json found under {[str(r) for r in search_roots]}."
            )
        errors: list[str] = []
        for bundle_dir in candidates:
            try:
                return cls.load_bundle(
                    bundle_dir,
                    verify_checksums=verify_checksums,
                    expected_byte_semantics=expected_byte_semantics,
                    strict_feature_parity=strict_feature_parity,
                )
            except Exception as exc:
                errors.append(f"{bundle_dir}: {exc}")
        raise ModelIntegrityError(
            "Failed to load any discovered model bundle: " + "; ".join(errors)
        )
