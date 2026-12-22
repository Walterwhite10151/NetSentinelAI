"""Versioned OOD reference statistics builder compatible with detection.model_manager.OODReferenceStats."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import numpy as np

from data_pipeline.config import OODConfig
from data_pipeline._schema_bridge import CANONICAL_FEATURE_NAMES, CANONICAL_SCHEMA_HASH, SCHEMA_VERSION

OOD_NON_ATTACK_DISCLAIMER = (
    "Elevated OOD distance indicates traffic differs statistically from reference training "
    "profiles. Unfamiliar legitimate traffic (e.g., new software, VPNs, local LAN tools) "
    "MUST NOT be automatically labelled malicious."
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class RobustOODProfile:
    """Exact mirror of Martin's ClassOODProfile JSON contract."""

    medians: np.ndarray
    iqr_scales: np.ndarray
    lower_bounds: np.ndarray
    upper_bounds: np.ndarray

    @classmethod
    def fit(cls, X: np.ndarray, config: OODConfig) -> "RobustOODProfile":
        medians = np.median(X, axis=0)
        q25 = np.percentile(X, 25.0, axis=0)
        q75 = np.percentile(X, 75.0, axis=0)
        iqr = q75 - q25
        mad = np.median(np.abs(X - medians), axis=0) * 1.4826
        std = np.std(X, axis=0)
        floor = config.scale_floor

        # Matches detection/model_manager.py ClassOODProfile.fit fallback hierarchy
        scales = np.where(
            iqr > floor,
            iqr,
            np.where(mad > floor, mad, np.where(std > floor, std, 1.0)),
        )
        p_lo = np.percentile(X, config.lower_quantile, axis=0)
        p_hi = np.percentile(X, config.upper_quantile, axis=0)
        margin = config.margin_scale_factor * scales
        return cls(
            medians=medians,
            iqr_scales=scales,
            lower_bounds=p_lo - margin,
            upper_bounds=p_hi + margin,
        )

    def score(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        z = np.clip(np.abs(X - self.medians) / self.iqr_scales, 0.0, 50.0)
        rms_z = np.sqrt(np.mean(z ** 2, axis=1))
        top3_z = np.mean(np.sort(z, axis=1)[:, -3:], axis=1)
        ood_distance = 0.5 * rms_z + 0.5 * top3_z
        oor = np.mean((X < self.lower_bounds) | (X > self.upper_bounds), axis=1)
        return ood_distance, oor

    def deviating_features(self, x_row: np.ndarray, top_k: int = 5) -> list[tuple[str, float]]:
        row = np.asarray(x_row, dtype=np.float64).reshape(-1)
        z = np.clip(np.abs(row - self.medians) / self.iqr_scales, 0.0, 50.0)
        ranked = np.argsort(z)[::-1]
        return [
            (CANONICAL_FEATURE_NAMES[int(idx)], float(z[int(idx)]))
            for idx in ranked[:top_k]
            if float(z[int(idx)]) > 0.0
        ]

    def to_dict(self) -> dict[str, list[float]]:
        return {
            "medians": self.medians.tolist(),
            "iqr_scales": self.iqr_scales.tolist(),
            "lower_bounds": self.lower_bounds.tolist(),
            "upper_bounds": self.upper_bounds.tolist(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RobustOODProfile":
        return cls(
            medians=np.asarray(data["medians"], dtype=np.float64),
            iqr_scales=np.asarray(data["iqr_scales"], dtype=np.float64),
            lower_bounds=np.asarray(data["lower_bounds"], dtype=np.float64),
            upper_bounds=np.asarray(data["upper_bounds"], dtype=np.float64),
        )


@dataclass(frozen=True)
class OODReferenceArtifact:
    """Versioned OOD reference stats directly loadable by detection.model_manager.OODReferenceStats."""

    bundle_version: str
    schema_version: str
    schema_hash: str
    created_at_utc: str
    dataset_source: str
    byte_semantics: str
    class_profiles: dict[str, RobustOODProfile]
    sample_counts_per_class: dict[str, int]
    disclaimer: str = OOD_NON_ATTACK_DISCLAIMER

    def to_ood_stats_dict(self) -> dict[str, Any]:
        """Return exact dict schema expected by ``OODReferenceStats.from_dict()``."""
        return {
            "class_profiles": {
                cls_name: prof.to_dict()
                for cls_name, prof in self.class_profiles.items()
            }
        }

    def top_deviating_features(
        self,
        x_row: np.ndarray,
        top_k: int = 5,
    ) -> tuple[str, float, list[tuple[str, float]]]:
        """Identify closest known profile, its OOD distance, and top deviating features."""
        row_2d = np.asarray(x_row, dtype=np.float64).reshape(1, -1)
        best_name = ""
        best_dist = float("inf")
        best_prof: RobustOODProfile | None = None
        for cls_name, prof in self.class_profiles.items():
            d_arr, _ = prof.score(row_2d)
            d_val = float(d_arr[0])
            if d_val < best_dist:
                best_dist = d_val
                best_name = cls_name
                best_prof = prof
        if best_prof is None:
            return "", 0.0, []
        return best_name, best_dist, best_prof.deviating_features(row_2d[0], top_k=top_k)

    def save(self, output_dir: str | Path) -> tuple[Path, Path]:
        """Save ``ood_stats.json`` (Martin-compatible) and companion metadata JSON with SHA-256."""
        target_dir = Path(output_dir)
        target_dir.mkdir(parents=True, exist_ok=True)

        ood_stats_path = target_dir / "ood_stats.json"
        ood_text = json.dumps(self.to_ood_stats_dict(), indent=2)
        ood_bytes = ood_text.encode("utf-8")
        ood_stats_path.write_bytes(ood_bytes)

        meta = {
            "bundle_version": self.bundle_version,
            "schema_version": self.schema_version,
            "schema_hash": self.schema_hash,
            "created_at_utc": self.created_at_utc,
            "dataset_source": self.dataset_source,
            "byte_semantics": self.byte_semantics,
            "sample_counts_per_class": dict(self.sample_counts_per_class),
            "ood_stats_sha256": _sha256_bytes(ood_bytes),
            "disclaimer": self.disclaimer,
        }
        meta_path = target_dir / "ood_reference_metadata.json"
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return ood_stats_path, meta_path

    @classmethod
    def load(cls, output_dir: str | Path, verify_checksum: bool = True) -> "OODReferenceArtifact":
        source_dir = Path(output_dir)
        ood_path = source_dir / "ood_stats.json"
        meta_path = source_dir / "ood_reference_metadata.json"
        ood_bytes = ood_path.read_bytes()
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if verify_checksum:
            expected = meta.get("ood_stats_sha256", "")
            actual = _sha256_bytes(ood_bytes)
            if not expected or expected != actual:
                raise ValueError(
                    f"ood_stats.json SHA-256 mismatch: expected={expected}, actual={actual}"
                )
        raw = json.loads(ood_bytes.decode("utf-8"))
        profiles = {
            k: RobustOODProfile.from_dict(v)
            for k, v in raw["class_profiles"].items()
        }
        return cls(
            bundle_version=str(meta["bundle_version"]),
            schema_version=str(meta["schema_version"]),
            schema_hash=str(meta["schema_hash"]),
            created_at_utc=str(meta["created_at_utc"]),
            dataset_source=str(meta.get("dataset_source", "unspecified")),
            byte_semantics=str(meta.get("byte_semantics", "unknown")),
            class_profiles=profiles,
            sample_counts_per_class={str(k): int(v) for k, v in meta.get("sample_counts_per_class", {}).items()},
        )


def build_ood_reference(
    X_train: np.ndarray,
    labels_train: Sequence[str] | None = None,
    config: OODConfig | None = None,
    dataset_source: str = "unspecified",
    byte_semantics: str = "l3_ip_total",
) -> OODReferenceArtifact:
    """Fit robust OOD reference statistics strictly from approved training data."""
    cfg = config or OODConfig()
    arr = np.asarray(X_train, dtype=np.float64)
    if arr.ndim != 2 or arr.shape[1] != len(CANONICAL_FEATURE_NAMES):
        raise ValueError(
            f"Expected shape (N, {len(CANONICAL_FEATURE_NAMES)}), got {arr.shape}."
        )
    if arr.shape[0] == 0:
        raise ValueError("Cannot build OOD reference stats from an empty training array.")
    if not np.all(np.isfinite(arr)):
        raise ValueError("Training array for OOD reference stats must be completely finite (no NaN/inf).")

    profiles: dict[str, RobustOODProfile] = {}
    counts: dict[str, int] = {}

    if labels_train is None or not cfg.include_class_conditional:
        profiles["REFERENCE"] = RobustOODProfile.fit(arr, cfg)
        counts["REFERENCE"] = int(arr.shape[0])
    else:
        y = np.asarray([str(lbl) for lbl in labels_train])
        if len(y) != arr.shape[0]:
            raise ValueError("X_train and labels_train lengths must match.")
        for cls_name in sorted(set(y.tolist())):
            mask = y == cls_name
            n_cls = int(np.sum(mask))
            if n_cls > 0:
                profiles[cls_name] = RobustOODProfile.fit(arr[mask], cfg)
                counts[cls_name] = n_cls

    return OODReferenceArtifact(
        bundle_version=cfg.bundle_version,
        schema_version=SCHEMA_VERSION,
        schema_hash=CANONICAL_SCHEMA_HASH,
        created_at_utc=datetime.now(timezone.utc).isoformat(),
        dataset_source=dataset_source,
        byte_semantics=byte_semantics,
        class_profiles=profiles,
        sample_counts_per_class=counts,
    )
