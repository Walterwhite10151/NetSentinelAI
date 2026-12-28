"""Deterministic, auditable model selection policy for NetSentinel AI 2.0.

Evaluates available model bundles against:
- Artifact presence and SHA-256 / schema 2.0.0 compatibility
- L3 byte semantics (`l3_ip_total`) feature parity
- Estimator calibration completeness and calibration method provenance
- Supported attack classes (without falsely promoting unsupported classes)
- Validation provenance (never auto-promoting unvalidated models)
- Operating environment, deployment mode (`endpoint` vs `network_sensor`), and RAM budget

Selection is strictly deterministic and sticky per pipeline session (no per-flow
model switching). Manual overrides and safe `baseline-only` fallbacks are always
preserved and audited on every prediction via `ModelBundleMetadata` and
`DecisionBreakdown`.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
from typing import Any, Literal, Sequence

from pydantic import BaseModel, Field

from detection.contracts import ModelBundleMetadata
from detection.model_manager import (
    KNOWN_DATASET_LIMITATIONS,
    ModelIntegrityError,
    ModelManager,
    SchemaValidationError,
)
from detection.schema import CANONICAL_BYTE_SEMANTICS, CANONICAL_CLASSES


DeploymentMode = Literal["endpoint", "network_sensor"]
SelectionMode = Literal["adaptive", "manual_override", "baseline_only"]

_SUPERVISED_SLOTS = ("rf_binary", "xgb_binary", "rf_multiclass", "xgb_multiclass")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _probe_host_memory_mb() -> tuple[float | None, float | None]:
    """Return `(total_ram_mb, available_ram_mb)` across Windows, Linux, and macOS without psutil."""
    sys_name = platform.system().lower()
    if "windows" in sys_name:
        try:
            import ctypes

            class _MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
                total_mb = round(float(stat.ullTotalPhys) / (1024.0 * 1024.0), 2)
                avail_mb = round(float(stat.ullAvailPhys) / (1024.0 * 1024.0), 2)
                return total_mb, avail_mb
        except Exception:
            return None, None
    elif "linux" in sys_name:
        try:
            meminfo = Path("/proc/meminfo").read_text(encoding="utf-8")
            vals: dict[str, float] = {}
            for line in meminfo.splitlines():
                parts = line.split(":", 1)
                if len(parts) != 2:
                    continue
                key = parts[0].strip()
                nums = parts[1].strip().split()
                if nums and nums[0].isdigit():
                    vals[key] = float(nums[0]) / 1024.0
            total_mb = round(vals["MemTotal"], 2) if "MemTotal" in vals else None
            avail_val = vals.get("MemAvailable", vals.get("MemFree"))
            avail_mb = round(avail_val, 2) if avail_val is not None else None
            return total_mb, avail_mb
        except Exception:
            return None, None
    elif "darwin" in sys_name:
        try:
            import subprocess

            res = subprocess.run(
                ["sysctl", "-n", "hw.memsize"],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            total_mb = (
                round(float(res.stdout.strip()) / (1024.0 * 1024.0), 2)
                if res.returncode == 0 and res.stdout.strip().isdigit()
                else None
            )
            return total_mb, None
        except Exception:
            return None, None
    return None, None


class HostEnvironmentProfile(BaseModel):
    """Runtime host and capture profile used by `ModelSelectionPolicy`."""

    os_name: str
    deployment_mode: DeploymentMode = "endpoint"
    capture_topology: str = "local_nic"
    total_ram_mb: float | None = None
    available_ram_mb: float | None = None
    cpu_count: int | None = None
    capture_interface: str | None = None
    is_wifi_interface: bool = False
    rsc_coalescing_observed: bool = False
    observed_packet_len_max: int | None = None


def inspect_host_environment(
    *,
    deployment_mode: DeploymentMode = "endpoint",
    capture_topology: str = "local_nic",
    capture_interface: str | None = None,
    collector_metrics: dict[str, Any] | None = None,
) -> HostEnvironmentProfile:
    """Inspect real host OS, memory, and passive collector characteristics."""
    total_mb, avail_mb = _probe_host_memory_mb()
    iface_lower = str(capture_interface or "").lower()
    is_wifi = any(tok in iface_lower for tok in ("wi-fi", "wifi", "wlan", "airport", "wireless"))
    metrics = collector_metrics or {}
    rsc_obs = bool(metrics.get("rsc_coalescing_detected", False))
    pkt_max = metrics.get("observed_packet_len_max")
    return HostEnvironmentProfile(
        os_name=platform.system() or "unknown",
        deployment_mode=deployment_mode,
        capture_topology=str(capture_topology or "local_nic"),
        total_ram_mb=total_mb,
        available_ram_mb=avail_mb,
        cpu_count=os.cpu_count(),
        capture_interface=capture_interface,
        is_wifi_interface=is_wifi,
        rsc_coalescing_observed=rsc_obs,
        observed_packet_len_max=int(pkt_max) if pkt_max is not None else None,
    )


class ModelSelectionPolicy(BaseModel):
    """Explicit, deterministic policy governing adaptive ML bundle selection."""

    policy_version: str = "2.0.0-adaptive-policy-1"
    selection_mode: SelectionMode = "adaptive"
    manual_profile_or_dir: str | None = None
    deployment_mode: DeploymentMode = "endpoint"
    require_schema_compatibility: bool = True
    require_l3_byte_parity: bool = True
    require_all_supervised_calibrated: bool = True
    strict_calibration_required: bool = False
    require_validation_provenance: bool = True
    preferred_classes: tuple[str, ...] = ("DOS_DDOS", "BOTNET", "WEB_ATTACK", "BRUTE_FORCE")
    max_bundle_ram_mb: float = Field(1500.0, gt=0.0)
    min_available_ram_for_ml_mb: float = Field(256.0, ge=0.0)
    prefer_low_fpr_on_endpoint_rsc: bool = True
    sticky_within_session: bool = True


class CandidateEvaluationRecord(BaseModel):
    """Structured compatibility, calibration, provenance, and score breakdown per bundle."""

    profile_id: str
    bundle_dir: str
    bundle_version: str
    eligible: bool
    disqualification_reasons: list[str] = Field(default_factory=list)
    selection_reasons: list[str] = Field(default_factory=list)
    schema_compatible: bool = False
    byte_semantics: str = "unknown"
    l3_parity_ok: bool = False
    all_supervised_calibrated: bool = False
    cv_calibrated_slots: int = 0
    uncalibrated_slots: list[str] = Field(default_factory=list)
    validation_provenance_present: bool = False
    validated_attack_classes: list[str] = Field(default_factory=list)
    unverified_classes: list[str] = Field(default_factory=list)
    estimated_footprint_mb: float | None = None
    binary_f1_macro: float | None = None
    binary_brier: float | None = None
    binary_ece: float | None = None
    attack_threshold: float | None = None
    score: float = 0.0


class ModelSelectionDecision(BaseModel):
    """Auditable decision produced by `AdaptiveModelSelector`."""

    policy_version: str
    selection_mode: SelectionMode
    selected_profile_id: str | None = None
    selected_bundle_dir: str | None = None
    selected_bundle_version: str = "baseline-only"
    fallback_to_baseline_only: bool = False
    sticky_within_session: bool = True
    selection_timestamp_utc: datetime = Field(default_factory=_utc_now)
    environment: HostEnvironmentProfile
    reasons: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    candidates_evaluated: list[CandidateEvaluationRecord] = Field(default_factory=list)


def _estimate_bundle_memory_mb(bundle_dir: Path, provenance: dict[str, Any]) -> float:
    trained_meta = provenance.get("trained_metadata")
    if isinstance(trained_meta, dict) and trained_meta.get("estimated_runtime_ram_mb") is not None:
        return round(float(trained_meta["estimated_runtime_ram_mb"]), 2)
    disk_bytes = sum(
        p.stat().st_size
        for p in bundle_dir.iterdir()
        if p.is_file() and p.suffix.lower() in (".joblib", ".json")
    )
    # RandomForest / XGBoost / SHAP deserialized trees + runtime workspace typically ~3x compressed disk + 96 MB
    return round((disk_bytes / (1024.0 * 1024.0)) * 3.0 + 96.0, 2)


def _evaluate_candidate_manifest(
    bundle_dir: Path,
    policy: ModelSelectionPolicy,
    environment: HostEnvironmentProfile,
    *,
    allow_unvalidated_manual: bool = False,
) -> CandidateEvaluationRecord:
    base_info = ModelManager.inspect_bundle_manifest(bundle_dir)
    profile_id = str(base_info.get("profile_id") or bundle_dir.name)
    bundle_version = str(base_info.get("bundle_version") or "unknown")
    disqual: list[str] = []
    reasons: list[str] = []

    if not base_info.get("compatible", False):
        err = str(base_info.get("error") or "incompatible_manifest")
        disqual.append(f"Schema/artifact check failed: {err}")
        return CandidateEvaluationRecord(
            profile_id=profile_id,
            bundle_dir=str(bundle_dir),
            bundle_version=bundle_version,
            eligible=False,
            disqualification_reasons=disqual,
            schema_compatible=False,
            byte_semantics=str(base_info.get("byte_semantics") or "unknown"),
        )

    manifest_path = bundle_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    provenance = manifest.get("dataset_provenance") if isinstance(manifest.get("dataset_provenance"), dict) else {}
    val_metrics = manifest.get("validation_metrics") if isinstance(manifest.get("validation_metrics"), dict) else {}
    cal_status = manifest.get("calibration_status") if isinstance(manifest.get("calibration_status"), dict) else {}
    decision_policy = manifest.get("decision_policy") if isinstance(manifest.get("decision_policy"), dict) else {}

    byte_sem = str(manifest.get("byte_semantics") or base_info.get("byte_semantics") or "unknown")
    l3_ok = byte_sem == CANONICAL_BYTE_SEMANTICS
    if policy.require_l3_byte_parity and not l3_ok:
        disqual.append(
            f"Feature parity mismatch: bundle byte_semantics='{byte_sem}', expected '{CANONICAL_BYTE_SEMANTICS}'."
        )
    elif l3_ok:
        reasons.append("Canonical schema 2.0.0 with L3 IP total byte parity (l3_ip_total).")

    uncal_slots: list[str] = []
    cv_cal_slots = 0
    prefit_only_slots = 0
    for slot in _SUPERVISED_SLOTS:
        slot_meta = cal_status.get(slot) if isinstance(cal_status.get(slot), dict) else {}
        is_cal = bool(slot_meta.get("calibrated", False))
        method = str(slot_meta.get("method") or "unknown")
        folds = slot_meta.get("cv") if slot_meta.get("cv") is not None else slot_meta.get("cv_folds")
        if not is_cal or "uncalibrated" in method:
            uncal_slots.append(slot)
        else:
            if isinstance(folds, int) and folds >= 2:
                cv_cal_slots += 1
            elif "prefit" in method:
                prefit_only_slots += 1
            else:
                cv_cal_slots += 1

    all_cal = len(uncal_slots) == 0
    if not all_cal and policy.strict_calibration_required:
        disqual.append(f"Strict calibration policy rejected uncalibrated slots: {uncal_slots}.")
    elif all_cal and cv_cal_slots == len(_SUPERVISED_SLOTS):
        reasons.append("All 4 supervised estimators have multi-fold CV probability calibration.")
    elif all_cal:
        reasons.append(f"All 4 supervised estimators flagged calibrated ({cv_cal_slots} CV-fold, {prefit_only_slots} prefit).")
    else:
        reasons.append(f"Partially calibrated: uncalibrated slot(s)={uncal_slots} (penalized under adaptive policy).")

    # Validation provenance check: never auto-promote unvalidated models
    dataset_src = str(provenance.get("dataset_source") or "").strip()
    has_val_metrics = bool(val_metrics) and any(
        isinstance(val_metrics.get(k), dict) and val_metrics[k].get("f1_macro") is not None
        for k in ("xgb_binary", "rf_binary", "xgb_multiclass", "rf_multiclass")
    )
    provenance_ok = bool(dataset_src) and has_val_metrics and not bool(provenance.get("synthetic_only", False))
    if policy.require_validation_provenance and not provenance_ok and not allow_unvalidated_manual:
        disqual.append(
            "Missing genuine validation metrics or dataset provenance; adaptive policy will not promote unvalidated models."
        )
    elif provenance_ok:
        reasons.append(f"Verified dataset provenance: '{dataset_src}'.")

    # Supported attack classes & explicit limitations
    rf_classes = list(manifest.get("rf_multiclass_classes") or manifest.get("classes") or CANONICAL_CLASSES)
    xgb_classes = list(manifest.get("xgb_multiclass_classes") or manifest.get("classes") or CANONICAL_CLASSES)
    intersect_classes = [c for c in CANONICAL_CLASSES if c in rf_classes and c in xgb_classes]
    unverified_classes = [c for c in CANONICAL_CLASSES if c not in intersect_classes]
    if "PORT_SCAN" not in intersect_classes:
        reasons.append("PORT_SCAN absent from multiclass training support (kept NOT VERIFIED).")
    elif "PORT_SCAN" in KNOWN_DATASET_LIMITATIONS:
        unverified_classes.append("PORT_SCAN")

    # Resource check
    est_ram_mb = _estimate_bundle_memory_mb(bundle_dir, provenance)
    if est_ram_mb > policy.max_bundle_ram_mb:
        disqual.append(
            f"Estimated runtime RAM {est_ram_mb:.1f} MB exceeds policy cap {policy.max_bundle_ram_mb:.1f} MB."
        )
    if (
        environment.available_ram_mb is not None
        and environment.available_ram_mb < policy.min_available_ram_for_ml_mb
    ):
        disqual.append(
            f"Available host RAM ({environment.available_ram_mb:.1f} MB) is below ML safety floor "
            f"({policy.min_available_ram_for_ml_mb:.1f} MB)."
        )

    xgb_val = val_metrics.get("xgb_binary") if isinstance(val_metrics.get("xgb_binary"), dict) else {}
    rf_val = val_metrics.get("rf_binary") if isinstance(val_metrics.get("rf_binary"), dict) else {}
    f1_vals = [float(v["f1_macro"]) for v in (xgb_val, rf_val) if v.get("f1_macro") is not None]
    brier_vals = [float(v["brier_score"]) for v in (xgb_val, rf_val) if v.get("brier_score") is not None]
    ece_vals = [
        float(v["expected_calibration_error"])
        for v in (xgb_val, rf_val)
        if v.get("expected_calibration_error") is not None
    ]
    avg_f1 = round(sum(f1_vals) / len(f1_vals), 6) if f1_vals else None
    avg_brier = round(sum(brier_vals) / len(brier_vals), 6) if brier_vals else None
    avg_ece = round(sum(ece_vals) / len(ece_vals), 6) if ece_vals else None
    att_thr = (
        float(decision_policy["attack_threshold"])
        if decision_policy.get("attack_threshold") is not None
        else None
    )

    # Deterministic scoring according to policy + deployment mode
    score = 0.0
    if not disqual:
        if all_cal:
            score += 35.0
        elif policy.require_all_supervised_calibrated:
            score -= 25.0
        score += 4.0 * cv_cal_slots
        score += 1.0 * prefit_only_slots
        if provenance.get("host_disjoint_validated") is True:
            score += 8.0
            reasons.append("Host-disjoint validation evidence recorded in bundle provenance.")
        if provenance.get("dos_training_covered") is True or "dos" in profile_id.lower() or "v2" in profile_id.lower():
            score += 3.0 if environment.deployment_mode == "network_sensor" else 1.5

        covered_pref = [c for c in policy.preferred_classes if c in intersect_classes]
        score += 3.0 * len(covered_pref)

        if avg_f1 is not None:
            score += 10.0 * min(max(avg_f1, 0.0), 1.0)
        if avg_brier is not None:
            score += max(0.0, 6.0 * (1.0 - min(avg_brier / 0.10, 1.0)))
        if avg_ece is not None:
            score += max(0.0, 6.0 * (1.0 - min(avg_ece / 0.10, 1.0)))

        # Endpoint / Wi-Fi RSC environments penalize aggressive low-threshold / fallback bundles
        endpoint_sensitive = (
            environment.deployment_mode == "endpoint"
            or environment.is_wifi_interface
            or environment.rsc_coalescing_observed
        )
        if endpoint_sensitive and policy.prefer_low_fpr_on_endpoint_rsc:
            if not all_cal:
                score -= 18.0
                reasons.append("Endpoint/Wi-Fi policy penalized uncalibrated binary fallback.")
            if prefit_only_slots > 0 and avg_ece is not None and avg_ece > 0.02:
                score -= 4.0
            if avg_ece is not None and avg_ece <= 0.003 and all_cal:
                score += 3.0
                reasons.append(f"Endpoint FPR protection rewards tight CV calibration (ECE={avg_ece:.4f}).")
            if bool(decision_policy.get("uncalibrated_estimator_guard")) and float(decision_policy.get("ood_override_min_binary_prob", 0.0)) >= 0.65:
                score += 2.0
                reasons.append("Bundle enforces OOD high-confidence and uncalibrated estimator guards.")
            if att_thr is not None and att_thr >= 0.28:
                score += 2.0
                reasons.append(f"Endpoint FPR protection favors conservative threshold {att_thr:.2f}.")
            elif att_thr is not None and att_thr < 0.25:
                score -= 4.0
        elif environment.deployment_mode == "network_sensor":
            if avg_f1 is not None and avg_f1 >= 0.995:
                score += 3.0
            if est_ram_mb <= 350.0:
                score += 1.0

    return CandidateEvaluationRecord(
        profile_id=profile_id,
        bundle_dir=str(bundle_dir),
        bundle_version=bundle_version,
        eligible=len(disqual) == 0,
        disqualification_reasons=disqual,
        selection_reasons=reasons,
        schema_compatible=True,
        byte_semantics=byte_sem,
        l3_parity_ok=l3_ok,
        all_supervised_calibrated=all_cal,
        cv_calibrated_slots=cv_cal_slots,
        uncalibrated_slots=uncal_slots,
        validation_provenance_present=provenance_ok,
        validated_attack_classes=intersect_classes,
        unverified_classes=sorted(set(unverified_classes)),
        estimated_footprint_mb=est_ram_mb,
        binary_f1_macro=avg_f1,
        binary_brier=avg_brier,
        binary_ece=avg_ece,
        attack_threshold=att_thr,
        score=round(score, 4),
    )


def _resolve_manual_target(manual_ref: str, search_roots: Sequence[str | Path]) -> Path | None:
    raw_path = Path(manual_ref)
    if raw_path.is_dir() and (raw_path / "manifest.json").is_file():
        return raw_path
    for root in search_roots:
        candidate = Path(root) / manual_ref
        if candidate.is_dir() and (candidate / "manifest.json").is_file():
            return candidate
    for discovered in ModelManager.discover_bundles(search_roots=search_roots):
        if discovered.name == manual_ref:
            return discovered
    return None


class AdaptiveModelSelector:
    """Deterministic selector pairing `ModelSelectionPolicy` with `ModelManager`."""

    @staticmethod
    def select_and_load(
        *,
        search_roots: Sequence[str | Path] = ("models/v2", "models"),
        policy: ModelSelectionPolicy | None = None,
        environment: HostEnvironmentProfile | None = None,
        verify_checksums: bool = True,
        expected_byte_semantics: str | None = CANONICAL_BYTE_SEMANTICS,
        strict_feature_parity: bool = False,
        allow_unvalidated_manual: bool = False,
    ) -> tuple[ModelManager | None, ModelSelectionDecision]:
        """Evaluate all available bundles and load the winning bundle (or safe baseline-only fallback)."""
        eff_policy = policy or ModelSelectionPolicy()
        eff_env = environment or inspect_host_environment(deployment_mode=eff_policy.deployment_mode)

        manual_raw = (eff_policy.manual_profile_or_dir or "").strip()
        if eff_policy.selection_mode == "baseline_only" or manual_raw.lower() == "baseline-only":
            decision = ModelSelectionDecision(
                policy_version=eff_policy.policy_version,
                selection_mode="baseline_only",
                selected_profile_id="baseline-only",
                selected_bundle_dir=None,
                selected_bundle_version="baseline-only",
                fallback_to_baseline_only=True,
                sticky_within_session=eff_policy.sticky_within_session,
                environment=eff_env,
                reasons=["Explicit baseline-only mode requested; ML inference intentionally disabled."],
            )
            return None, decision

        # Manual override path (never silently falls back to a different candidate on validation mismatch)
        if manual_raw and manual_raw.lower() != "auto":
            target_dir = _resolve_manual_target(manual_raw, search_roots)
            if target_dir is None:
                decision = ModelSelectionDecision(
                    policy_version=eff_policy.policy_version,
                    selection_mode="manual_override",
                    selected_profile_id=manual_raw,
                    selected_bundle_dir=None,
                    selected_bundle_version="unavailable-baseline-only",
                    fallback_to_baseline_only=True,
                    sticky_within_session=eff_policy.sticky_within_session,
                    environment=eff_env,
                    reasons=[f"Manual model profile '{manual_raw}' not found under {[str(r) for r in search_roots]}."],
                    warnings=["Falling back cleanly to local-baseline-only mode."],
                )
                return None, decision

            eval_rec = _evaluate_candidate_manifest(
                target_dir,
                eff_policy,
                eff_env,
                allow_unvalidated_manual=allow_unvalidated_manual,
            )
            if not eval_rec.eligible:
                decision = ModelSelectionDecision(
                    policy_version=eff_policy.policy_version,
                    selection_mode="manual_override",
                    selected_profile_id=eval_rec.profile_id,
                    selected_bundle_dir=str(target_dir),
                    selected_bundle_version="incompatible-baseline-only",
                    fallback_to_baseline_only=True,
                    sticky_within_session=eff_policy.sticky_within_session,
                    environment=eff_env,
                    reasons=[
                        f"Manual override '{eval_rec.profile_id}' failed compatibility/policy checks and was NOT swapped automatically."
                    ]
                    + eval_rec.disqualification_reasons,
                    warnings=["Safe fallback to local-baseline-only mode engaged."],
                    candidates_evaluated=[eval_rec],
                )
                return None, decision

            try:
                mm = ModelManager.load_bundle(
                    target_dir,
                    verify_checksums=verify_checksums,
                    expected_byte_semantics=expected_byte_semantics,
                    strict_feature_parity=strict_feature_parity,
                )
                warnings: list[str] = []
                if not eval_rec.all_supervised_calibrated:
                    warnings.append(
                        f"Manual profile '{eval_rec.profile_id}' has uncalibrated estimator(s): {eval_rec.uncalibrated_slots}. "
                        "Uncalibrated-estimator escalation guard active."
                    )
                decision = ModelSelectionDecision(
                    policy_version=eff_policy.policy_version,
                    selection_mode="manual_override",
                    selected_profile_id=eval_rec.profile_id,
                    selected_bundle_dir=str(target_dir),
                    selected_bundle_version=mm.bundle_version,
                    fallback_to_baseline_only=False,
                    sticky_within_session=eff_policy.sticky_within_session,
                    environment=eff_env,
                    reasons=[f"Manual override selected '{eval_rec.profile_id}' ({mm.bundle_version})."]
                    + eval_rec.selection_reasons,
                    warnings=warnings,
                    candidates_evaluated=[eval_rec],
                )
                return mm, decision
            except (ModelIntegrityError, SchemaValidationError, OSError, ValueError) as exc:
                decision = ModelSelectionDecision(
                    policy_version=eff_policy.policy_version,
                    selection_mode="manual_override",
                    selected_profile_id=eval_rec.profile_id,
                    selected_bundle_dir=str(target_dir),
                    selected_bundle_version="error-baseline-only",
                    fallback_to_baseline_only=True,
                    sticky_within_session=eff_policy.sticky_within_session,
                    environment=eff_env,
                    reasons=[f"Manual bundle '{eval_rec.profile_id}' failed integrity/load validation: {exc}"],
                    warnings=["Safe fallback to local-baseline-only mode engaged."],
                    candidates_evaluated=[eval_rec],
                )
                return None, decision

        # Adaptive deterministic selection
        discovered = ModelManager.discover_bundles(search_roots=search_roots)
        if not discovered:
            decision = ModelSelectionDecision(
                policy_version=eff_policy.policy_version,
                selection_mode="adaptive",
                selected_profile_id=None,
                selected_bundle_dir=None,
                selected_bundle_version="unavailable-baseline-only",
                fallback_to_baseline_only=True,
                sticky_within_session=eff_policy.sticky_within_session,
                environment=eff_env,
                reasons=[f"No manifest-backed model bundles found under {[str(r) for r in search_roots]}."],
                warnings=["Operating in safe passive local-baseline-only mode."],
            )
            return None, decision

        evaluations = [
            _evaluate_candidate_manifest(bdir, eff_policy, eff_env, allow_unvalidated_manual=False)
            for bdir in discovered
        ]
        # Deterministic ordering: eligible first, highest score, lexical profile_id tie-breaker
        ranked = sorted(
            evaluations,
            key=lambda r: (0 if r.eligible else 1, -float(r.score), r.profile_id),
        )
        load_failures: list[str] = []
        for rec in ranked:
            if not rec.eligible:
                continue
            try:
                mm = ModelManager.load_bundle(
                    rec.bundle_dir,
                    verify_checksums=verify_checksums,
                    expected_byte_semantics=expected_byte_semantics,
                    strict_feature_parity=strict_feature_parity,
                )
                warnings = []
                if not rec.all_supervised_calibrated:
                    warnings.append(
                        f"Selected bundle '{rec.profile_id}' contains uncalibrated slot(s) {rec.uncalibrated_slots}; "
                        "uncalibrated-estimator abstention guard is enforced."
                    )
                if load_failures:
                    warnings.extend(load_failures)
                decision = ModelSelectionDecision(
                    policy_version=eff_policy.policy_version,
                    selection_mode="adaptive",
                    selected_profile_id=rec.profile_id,
                    selected_bundle_dir=rec.bundle_dir,
                    selected_bundle_version=mm.bundle_version,
                    fallback_to_baseline_only=False,
                    sticky_within_session=eff_policy.sticky_within_session,
                    environment=eff_env,
                    reasons=[
                        f"Adaptive policy selected '{rec.profile_id}' ({mm.bundle_version}) "
                        f"with score={rec.score:.2f} for deployment_mode='{eff_env.deployment_mode}'."
                    ]
                    + rec.selection_reasons,
                    warnings=warnings,
                    candidates_evaluated=ranked,
                )
                return mm, decision
            except (ModelIntegrityError, SchemaValidationError, OSError, ValueError) as exc:
                rec.eligible = False
                rec.disqualification_reasons.append(f"Artifact verification/load failed: {exc}")
                load_failures.append(f"{rec.profile_id} skipped after load verification failure: {exc}")

        decision = ModelSelectionDecision(
            policy_version=eff_policy.policy_version,
            selection_mode="adaptive",
            selected_profile_id=None,
            selected_bundle_dir=None,
            selected_bundle_version="unavailable-baseline-only",
            fallback_to_baseline_only=True,
            sticky_within_session=eff_policy.sticky_within_session,
            environment=eff_env,
            reasons=["No compatible verified ML bundle satisfied ModelSelectionPolicy."] + load_failures,
            warnings=["Operating safely in passive local-baseline-only mode."],
            candidates_evaluated=ranked,
        )
        return None, decision
