"""Comprehensive evaluation metrics for binary, multiclass, Isolation Forest, and DecisionEngine."""

from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any, Sequence

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from detection.contracts import ModelValidationMetrics
from detection.decision_engine import DecisionEngine
from detection.model_manager import ModelManager, _align_multiclass_probs
from detection.schema import AttackCategory, CANONICAL_CLASSES, Verdict
from training.calibration import (
    compute_binary_ece,
    compute_multiclass_ece,
    compute_probability_distribution,
    compute_reliability_bins,
)
from training.config import EvaluationConfig


@dataclass(frozen=True)
class BinaryEvaluationMetrics:
    """Complete evaluation report for a binary NORMAL vs ATTACK classifier."""

    model_name: str
    split_name: str
    threshold: float
    n_samples: int
    n_benign: int
    n_attack: int
    accuracy: float
    precision: float
    recall: float
    f1: float
    f1_macro: float
    roc_auc: float
    pr_auc: float
    fpr: float
    fnr: float
    fp_per_1k_benign: float
    confusion_matrix: list[list[int]]
    tn: int
    fp: int
    fn: int
    tp: int
    brier_score: float
    ece: float
    reliability_bins: list[dict[str, Any]]
    probability_distribution: dict[str, Any]

    def to_validation_metrics(self, notes: str = "") -> ModelValidationMetrics:
        """Convert to Martin's detection.contracts.ModelValidationMetrics."""
        return ModelValidationMetrics(
            model_name=self.model_name,
            pr_auc=round(float(np.clip(self.pr_auc, 0.0, 1.0)), 6),
            roc_auc=round(float(np.clip(self.roc_auc, 0.0, 1.0)), 6),
            f1_macro=round(float(np.clip(self.f1_macro, 0.0, 1.0)), 6),
            brier_score=round(float(np.clip(self.brier_score, 0.0, 1.0)), 6),
            expected_calibration_error=round(float(np.clip(self.ece, 0.0, 1.0)), 6),
            notes=notes,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_name": self.model_name,
            "split_name": self.split_name,
            "threshold": round(self.threshold, 4),
            "n_samples": self.n_samples,
            "n_benign": self.n_benign,
            "n_attack": self.n_attack,
            "accuracy": round(self.accuracy, 6),
            "precision": round(self.precision, 6),
            "recall": round(self.recall, 6),
            "f1": round(self.f1, 6),
            "f1_macro": round(self.f1_macro, 6),
            "roc_auc": round(self.roc_auc, 6),
            "pr_auc": round(self.pr_auc, 6),
            "fpr": round(self.fpr, 6),
            "fnr": round(self.fnr, 6),
            "fp_per_1k_benign": round(self.fp_per_1k_benign, 4),
            "confusion_matrix": self.confusion_matrix,
            "tn": self.tn,
            "fp": self.fp,
            "fn": self.fn,
            "tp": self.tp,
            "brier_score": round(self.brier_score, 6),
            "ece": round(self.ece, 6),
            "reliability_bins": self.reliability_bins,
            "probability_distribution": self.probability_distribution,
        }


@dataclass(frozen=True)
class MulticlassEvaluationMetrics:
    """Complete evaluation report for a 6-class canonical classifier."""

    model_name: str
    split_name: str
    n_samples: int
    present_classes: list[str]
    missing_classes: list[str]
    accuracy: float
    macro_precision: float
    macro_recall: float
    macro_f1: float
    weighted_f1: float
    macro_pr_auc: float
    macro_roc_auc_ovr: float | None
    per_class: dict[str, dict[str, Any]]
    confusion_matrix: list[list[int]]
    class_order: list[str]
    brier_score: float
    ece: float
    reliability_bins: list[dict[str, Any]]
    confidence_distribution: dict[str, Any]

    def to_validation_metrics(self, notes: str = "") -> ModelValidationMetrics:
        """Convert to Martin's detection.contracts.ModelValidationMetrics."""
        roc_val = self.macro_roc_auc_ovr if self.macro_roc_auc_ovr is not None else 0.0
        return ModelValidationMetrics(
            model_name=self.model_name,
            pr_auc=round(float(np.clip(self.macro_pr_auc, 0.0, 1.0)), 6),
            roc_auc=round(float(np.clip(roc_val, 0.0, 1.0)), 6),
            f1_macro=round(float(np.clip(self.macro_f1, 0.0, 1.0)), 6),
            brier_score=round(float(np.clip(self.brier_score, 0.0, 1.0)), 6),
            expected_calibration_error=round(float(np.clip(self.ece, 0.0, 1.0)), 6),
            notes=notes,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_name": self.model_name,
            "split_name": self.split_name,
            "n_samples": self.n_samples,
            "present_classes": self.present_classes,
            "missing_classes": self.missing_classes,
            "accuracy": round(self.accuracy, 6),
            "macro_precision": round(self.macro_precision, 6),
            "macro_recall": round(self.macro_recall, 6),
            "macro_f1": round(self.macro_f1, 6),
            "weighted_f1": round(self.weighted_f1, 6),
            "macro_pr_auc": round(self.macro_pr_auc, 6),
            "macro_roc_auc_ovr": round(self.macro_roc_auc_ovr, 6) if self.macro_roc_auc_ovr is not None else None,
            "per_class": self.per_class,
            "confusion_matrix": self.confusion_matrix,
            "class_order": self.class_order,
            "brier_score": round(self.brier_score, 6),
            "ece": round(self.ece, 6),
            "reliability_bins": self.reliability_bins,
            "confidence_distribution": self.confidence_distribution,
        }


@dataclass(frozen=True)
class IsolationForestMetrics:
    """Unsupervised anomaly-signal diagnostics (NOT confirmed attack accuracy)."""

    split_name: str
    n_samples: int
    n_benign: int
    n_attack: int
    anomaly_threshold: float
    benign_anomaly_rate: float
    benign_fp_per_1k: float
    attack_anomaly_rate: float
    roc_auc_separation: float | None
    pr_auc_separation: float | None
    benign_score_quantiles: dict[str, float]
    attack_score_quantiles: dict[str, float]
    disclaimer: str = (
        "Isolation Forest is an unsupervised novelty detector trained solely on benign traffic. "
        "Anomaly rates measure statistical deviation from benign patterns and MUST NOT be treated "
        "as confirmed attack detection accuracy."
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "split_name": self.split_name,
            "n_samples": self.n_samples,
            "n_benign": self.n_benign,
            "n_attack": self.n_attack,
            "anomaly_threshold": round(self.anomaly_threshold, 4),
            "benign_anomaly_rate": round(self.benign_anomaly_rate, 6),
            "benign_fp_per_1k": round(self.benign_fp_per_1k, 4),
            "attack_anomaly_rate": round(self.attack_anomaly_rate, 6),
            "roc_auc_separation": round(self.roc_auc_separation, 6) if self.roc_auc_separation is not None else None,
            "pr_auc_separation": round(self.pr_auc_separation, 6) if self.pr_auc_separation is not None else None,
            "benign_score_quantiles": self.benign_score_quantiles,
            "attack_score_quantiles": self.attack_score_quantiles,
            "disclaimer": self.disclaimer,
        }


@dataclass(frozen=True)
class FullEvaluationReport:
    """Side-by-side evaluation of all 5 model slots, weighted ensemble, and DecisionEngine."""

    split_name: str
    binary_models: dict[str, BinaryEvaluationMetrics]
    multiclass_models: dict[str, MulticlassEvaluationMetrics]
    isolation_forest: IsolationForestMetrics
    decision_engine_summary: dict[str, Any] | None = None
    target_checks: dict[str, Any] = field(default_factory=dict)
    inference_latency: dict[str, float] | None = None
    comparison_note: str = (
        "Binary, multiclass, and unsupervised anomaly metrics are reported separately "
        "and are NOT collapsed into an arbitrary single composite score."
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "split_name": self.split_name,
            "binary_models": {k: v.to_dict() for k, v in self.binary_models.items()},
            "multiclass_models": {k: v.to_dict() for k, v in self.multiclass_models.items()},
            "isolation_forest": self.isolation_forest.to_dict(),
            "decision_engine_summary": self.decision_engine_summary,
            "target_checks": self.target_checks,
            "inference_latency": self.inference_latency,
            "comparison_note": self.comparison_note,
        }


def _safe_quantiles(arr: np.ndarray) -> dict[str, float]:
    if arr.size == 0:
        return {}
    return {
        lbl: round(float(np.percentile(arr, q)), 6)
        for lbl, q in (("p05", 5), ("p25", 25), ("p50", 50), ("p75", 75), ("p90", 90), ("p95", 95), ("p99", 99))
    }


def evaluate_binary_model(
    y_true_binary: np.ndarray,
    y_prob_attack: np.ndarray,
    model_name: str,
    split_name: str = "test",
    threshold: float = 0.50,
    n_calibration_bins: int = 10,
) -> BinaryEvaluationMetrics:
    """Compute full binary classification and calibration metrics."""
    y_t = np.asarray(y_true_binary, dtype=np.int64)
    y_p = np.clip(np.asarray(y_prob_attack, dtype=np.float64), 0.0, 1.0)
    preds = (y_p >= threshold).astype(np.int64)

    cm = confusion_matrix(y_t, preds, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    n_benign = tn + fp
    n_attack = fn + tp

    fpr = fp / max(n_benign, 1)
    fnr = fn / max(n_attack, 1)
    fp_per_1k = fpr * 1000.0

    has_both = len(np.unique(y_t)) >= 2
    roc_auc = float(roc_auc_score(y_t, y_p)) if has_both else 0.0
    pr_auc = float(average_precision_score(y_t, y_p)) if n_attack > 0 else 0.0

    return BinaryEvaluationMetrics(
        model_name=model_name,
        split_name=split_name,
        threshold=float(threshold),
        n_samples=int(len(y_t)),
        n_benign=n_benign,
        n_attack=n_attack,
        accuracy=float(accuracy_score(y_t, preds)),
        precision=float(precision_score(y_t, preds, zero_division=0)),
        recall=float(recall_score(y_t, preds, zero_division=0)),
        f1=float(f1_score(y_t, preds, zero_division=0)),
        f1_macro=float(f1_score(y_t, preds, average="macro", zero_division=0)),
        roc_auc=roc_auc,
        pr_auc=pr_auc,
        fpr=float(fpr),
        fnr=float(fnr),
        fp_per_1k_benign=float(fp_per_1k),
        confusion_matrix=[[tn, fp], [fn, tp]],
        tn=tn,
        fp=fp,
        fn=fn,
        tp=tp,
        brier_score=float(brier_score_loss(y_t, y_p)),
        ece=compute_binary_ece(y_t, y_p, n_bins=n_calibration_bins),
        reliability_bins=compute_reliability_bins(y_t, y_p, n_bins=n_calibration_bins),
        probability_distribution=compute_probability_distribution(y_p, n_bins=n_calibration_bins),
    )


def evaluate_multiclass_model(
    y_true_labels: Sequence[str],
    probs_aligned: np.ndarray,
    model_name: str,
    split_name: str = "test",
    n_calibration_bins: int = 10,
) -> MulticlassEvaluationMetrics:
    """Compute full 6-class canonical multiclass classification and calibration metrics."""
    class_to_id = {c: i for i, c in enumerate(CANONICAL_CLASSES)}
    y_ids = np.asarray([class_to_id[str(lbl)] for lbl in y_true_labels], dtype=np.int64)
    p_mat = np.asarray(probs_aligned, dtype=np.float64)
    if p_mat.shape != (len(y_ids), len(CANONICAL_CLASSES)):
        raise ValueError(
            f"Expected aligned probability shape ({len(y_ids)}, {len(CANONICAL_CLASSES)}), got {p_mat.shape}."
        )
    row_sums = np.sum(p_mat, axis=1, keepdims=True)
    p_mat = np.clip(p_mat / np.where(row_sums > 0.0, row_sums, 1.0), 0.0, 1.0)
    preds = np.argmax(p_mat, axis=1)

    present_ids = sorted(int(c) for c in np.unique(y_ids))
    present_names = [CANONICAL_CLASSES[c] for c in present_ids]
    missing_names = [c for c in CANONICAL_CLASSES if c not in present_names]

    cm = confusion_matrix(y_ids, preds, labels=list(range(len(CANONICAL_CLASSES))))

    per_class: dict[str, dict[str, Any]] = {}
    prec_vals = precision_score(y_ids, preds, labels=present_ids, average=None, zero_division=0)
    rec_vals = recall_score(y_ids, preds, labels=present_ids, average=None, zero_division=0)
    f1_vals = f1_score(y_ids, preds, labels=present_ids, average=None, zero_division=0)
    pos_map = {cid: pos for pos, cid in enumerate(present_ids)}

    one_hot = np.eye(len(CANONICAL_CLASSES), dtype=np.float64)[y_ids]
    for cid, cname in enumerate(CANONICAL_CLASSES):
        support = int(np.sum(y_ids == cid))
        if cid in pos_map:
            pos = pos_map[cid]
            ovr_roc: float | None = None
            if len(present_ids) >= 2 and 0 < support < len(y_ids):
                ovr_roc = round(float(roc_auc_score(one_hot[:, cid], p_mat[:, cid])), 6)
            ovr_pr = round(float(average_precision_score(one_hot[:, cid], p_mat[:, cid])), 6)
            per_class[cname] = {
                "support": support,
                "precision": round(float(prec_vals[pos]), 6),
                "recall": round(float(rec_vals[pos]), 6),
                "f1": round(float(f1_vals[pos]), 6),
                "roc_auc_ovr": ovr_roc,
                "pr_auc_ovr": ovr_pr,
            }
        else:
            per_class[cname] = {
                "support": 0,
                "precision": None,
                "recall": None,
                "f1": None,
                "roc_auc_ovr": None,
                "pr_auc_ovr": None,
            }

    macro_prec = float(precision_score(y_ids, preds, labels=present_ids, average="macro", zero_division=0))
    macro_rec = float(recall_score(y_ids, preds, labels=present_ids, average="macro", zero_division=0))
    macro_f1 = float(f1_score(y_ids, preds, labels=present_ids, average="macro", zero_division=0))
    weighted_f1 = float(f1_score(y_ids, preds, labels=present_ids, average="weighted", zero_division=0))

    one_hot_present = one_hot[:, present_ids]
    probs_present = p_mat[:, present_ids]
    macro_pr_auc = float(average_precision_score(one_hot_present, probs_present, average="macro"))
    macro_roc_ovr: float | None = None
    if len(present_ids) == 2:
        macro_roc_ovr = float(roc_auc_score(one_hot_present[:, 1], probs_present[:, 1]))
    elif len(present_ids) > 2:
        macro_roc_ovr = float(
            roc_auc_score(one_hot_present, probs_present, average="macro", multi_class="ovr")
        )

    brier_norm = min(1.0, float(np.mean(np.sum((p_mat - one_hot) ** 2, axis=1))) / 2.0)
    ece = compute_multiclass_ece(y_ids, p_mat, n_bins=n_calibration_bins)
    top_conf = np.max(p_mat, axis=1)
    top_correct = (preds == y_ids).astype(np.float64)

    return MulticlassEvaluationMetrics(
        model_name=model_name,
        split_name=split_name,
        n_samples=int(len(y_ids)),
        present_classes=present_names,
        missing_classes=missing_names,
        accuracy=float(accuracy_score(y_ids, preds)),
        macro_precision=macro_prec,
        macro_recall=macro_rec,
        macro_f1=macro_f1,
        weighted_f1=weighted_f1,
        macro_pr_auc=macro_pr_auc,
        macro_roc_auc_ovr=macro_roc_ovr,
        per_class=per_class,
        confusion_matrix=cm.tolist(),
        class_order=list(CANONICAL_CLASSES),
        brier_score=brier_norm,
        ece=ece,
        reliability_bins=compute_reliability_bins(top_correct, top_conf, n_bins=n_calibration_bins),
        confidence_distribution=compute_probability_distribution(top_conf, n_bins=n_calibration_bins),
    )


def evaluate_isolation_forest(
    y_true_binary: np.ndarray,
    anomaly_scores: np.ndarray,
    anomaly_threshold: float = 0.78,
    split_name: str = "test",
) -> IsolationForestMetrics:
    """Evaluate Isolation Forest anomaly score distributions without equating anomaly == attack."""
    y_t = np.asarray(y_true_binary, dtype=np.int64)
    scores = np.clip(np.asarray(anomaly_scores, dtype=np.float64), 0.0, 1.0)
    benign_scores = scores[y_t == 0]
    attack_scores = scores[y_t == 1]

    benign_rate = float(np.mean(benign_scores >= anomaly_threshold)) if benign_scores.size else 0.0
    attack_rate = float(np.mean(attack_scores >= anomaly_threshold)) if attack_scores.size else 0.0

    has_both = benign_scores.size > 0 and attack_scores.size > 0
    roc_sep = float(roc_auc_score(y_t, scores)) if has_both else None
    pr_sep = float(average_precision_score(y_t, scores)) if has_both else None

    return IsolationForestMetrics(
        split_name=split_name,
        n_samples=int(len(y_t)),
        n_benign=int(benign_scores.size),
        n_attack=int(attack_scores.size),
        anomaly_threshold=float(anomaly_threshold),
        benign_anomaly_rate=benign_rate,
        benign_fp_per_1k=benign_rate * 1000.0,
        attack_anomaly_rate=attack_rate,
        roc_auc_separation=roc_sep,
        pr_auc_separation=pr_sep,
        benign_score_quantiles=_safe_quantiles(benign_scores),
        attack_score_quantiles=_safe_quantiles(attack_scores),
    )


def evaluate_with_decision_engine(
    model_manager: ModelManager,
    X: np.ndarray,
    y_labels: Sequence[str],
    max_rows: int = 5_000,
    random_state: int = 42,
) -> dict[str, Any]:
    """Evaluate end-to-end verdict routing through Martin's unmodified DecisionEngine."""
    from detection.contracts import BaselineAssessment

    n = len(y_labels)
    if n > max_rows:
        rng = np.random.default_rng(random_state)
        idx = np.sort(rng.choice(n, size=max_rows, replace=False))
        X_eval = X[idx]
        y_eval = np.asarray([str(y_labels[i]) for i in idx])
    else:
        X_eval = X
        y_eval = np.asarray([str(lbl) for lbl in y_labels])

    raw = model_manager.predict_raw(X_eval, check_bounds=False)
    engine = DecisionEngine(policy=model_manager.decision_policy)
    warmup_baseline = BaselineAssessment(
        host_scope="eval",
        baseline_status="WARMING_UP",
        observed_flows=0,
        warmup_required_flows=200,
        note="Offline batch evaluation without stateful local baseline.",
    )

    verdict_counts: dict[str, int] = {v.value: 0 for v in Verdict}
    verdicts_by_true: dict[str, dict[str, int]] = {}
    benign_total = 0
    benign_malicious = 0
    benign_review = 0
    attack_total = 0
    attack_malicious = 0
    attack_normal = 0
    attack_cat_correct = 0

    for i in range(len(y_eval)):
        true_lbl = str(y_eval[i])
        out = engine.evaluate_flow(
            rf_binary_prob=float(raw.rf_binary_prob[i]),
            xgb_binary_prob=float(raw.xgb_binary_prob[i]),
            rf_multiclass_probs=raw.rf_multiclass_probs[i],
            xgb_multiclass_probs=raw.xgb_multiclass_probs[i],
            isolation_forest_score=float(raw.isolation_forest_score[i]),
            ood_distance=float(raw.ood_distance[i]),
            ood_out_of_range_ratio=float(raw.ood_out_of_range_ratio[i]),
            baseline_assessment=warmup_baseline,
        )
        v_name = out.verdict.value
        verdict_counts[v_name] = verdict_counts.get(v_name, 0) + 1
        bucket = verdicts_by_true.setdefault(true_lbl, {})
        bucket[v_name] = bucket.get(v_name, 0) + 1

        if true_lbl == AttackCategory.NORMAL.value:
            benign_total += 1
            if out.verdict is Verdict.MALICIOUS:
                benign_malicious += 1
            elif out.verdict in (Verdict.UNCERTAIN_REVIEW, Verdict.UNKNOWN_OOD):
                benign_review += 1
        else:
            attack_total += 1
            if out.verdict is Verdict.MALICIOUS:
                attack_malicious += 1
                if out.attack_category == true_lbl:
                    attack_cat_correct += 1
            elif out.verdict is Verdict.NORMAL:
                attack_normal += 1

    fpr_malicious = benign_malicious / max(benign_total, 1)
    recall_malicious = attack_malicious / max(attack_total, 1)
    precision_malicious = attack_malicious / max(attack_malicious + benign_malicious, 1)

    return {
        "evaluated_rows": int(len(y_eval)),
        "subsampled_from": int(n),
        "verdict_counts": verdict_counts,
        "verdicts_by_true_class": verdicts_by_true,
        "operational_metrics": {
            "benign_total": benign_total,
            "benign_flagged_malicious_fpr": round(fpr_malicious, 6),
            "benign_fp_per_1k": round(fpr_malicious * 1000.0, 4),
            "benign_routed_to_review_or_ood_rate": round(benign_review / max(benign_total, 1), 6),
            "attack_total": attack_total,
            "attack_confirmed_malicious_recall": round(recall_malicious, 6),
            "attack_confirmed_precision": round(precision_malicious, 6),
            "attack_missed_as_normal_fnr": round(attack_normal / max(attack_total, 1), 6),
            "attack_category_accuracy_given_malicious": round(
                attack_cat_correct / max(attack_malicious, 1), 6
            ),
        },
        "ood_distance_quantiles": {
            "benign": _safe_quantiles(raw.ood_distance[y_eval == AttackCategory.NORMAL.value]),
            "attack": _safe_quantiles(raw.ood_distance[y_eval != AttackCategory.NORMAL.value]),
        },
    }


def check_provisional_targets(
    report: FullEvaluationReport,
    eval_cfg: EvaluationConfig,
) -> dict[str, Any]:
    """Compare observed metrics against provisional engineering targets honestly."""
    ens_bin = report.binary_models.get("weighted_binary_ensemble") or next(iter(report.binary_models.values()))
    ens_multi = report.multiclass_models.get("weighted_multiclass_ensemble") or next(iter(report.multiclass_models.values()))

    checks = {
        "binary_precision": {
            "target": f">= {eval_cfg.target_binary_precision:.2%}",
            "actual": round(ens_bin.precision, 6),
            "passed": ens_bin.precision >= eval_cfg.target_binary_precision,
        },
        "binary_fpr": {
            "target": f"<= {eval_cfg.target_binary_fpr:.2%}",
            "actual": round(ens_bin.fpr, 6),
            "passed": ens_bin.fpr <= eval_cfg.target_binary_fpr,
        },
        "binary_attack_recall": {
            "target": f">= {eval_cfg.target_binary_recall:.2%}",
            "actual": round(ens_bin.recall, 6),
            "passed": ens_bin.recall >= eval_cfg.target_binary_recall,
        },
        "multiclass_macro_f1": {
            "target": f">= {eval_cfg.target_multiclass_macro_f1:.2%}",
            "actual": round(ens_multi.macro_f1, 6),
            "passed": ens_multi.macro_f1 >= eval_cfg.target_multiclass_macro_f1,
        },
    }
    return checks


def evaluate_model_manager(
    model_manager: ModelManager,
    X: np.ndarray,
    y_labels: Sequence[str],
    split_name: str = "test",
    eval_cfg: EvaluationConfig | None = None,
    use_policy_threshold: bool = True,
) -> FullEvaluationReport:
    """Evaluate all 5 models + weighted ensembles (+ optional DecisionEngine) on a canonical split."""
    cfg = eval_cfg or EvaluationConfig()
    y_str = np.asarray([str(lbl) for lbl in y_labels])
    y_bin = (y_str != AttackCategory.NORMAL.value).astype(np.int64)

    t0 = time.perf_counter()
    raw = model_manager.predict_raw(X, check_bounds=False)
    elapsed_sec = max(time.perf_counter() - t0, 1e-9)
    n_rows = int(len(y_str))
    latency_stats = {
        "n_samples": n_rows,
        "total_ms": round(elapsed_sec * 1000.0, 4),
        "ms_per_flow": round((elapsed_sec * 1000.0) / max(n_rows, 1), 6),
        "flows_per_sec": round(n_rows / elapsed_sec, 2),
    }
    policy = model_manager.decision_policy
    w_rf_b, w_xgb_b = policy.normalized_binary_weights
    w_rf_m, w_xgb_m = policy.normalized_multiclass_weights

    ens_bin_prob = np.clip(w_rf_b * raw.rf_binary_prob + w_xgb_b * raw.xgb_binary_prob, 0.0, 1.0)
    ens_multi_prob = _align_multiclass_probs(
        w_rf_m * raw.rf_multiclass_probs + w_xgb_m * raw.xgb_multiclass_probs,
        CANONICAL_CLASSES,
        CANONICAL_CLASSES,
    )

    bin_thr = policy.attack_threshold if use_policy_threshold else cfg.default_binary_threshold
    binary_models = {
        "rf_binary": evaluate_binary_model(
            y_bin, raw.rf_binary_prob, "rf_binary", split_name, bin_thr, cfg.n_calibration_bins
        ),
        "xgb_binary": evaluate_binary_model(
            y_bin, raw.xgb_binary_prob, "xgb_binary", split_name, bin_thr, cfg.n_calibration_bins
        ),
        "weighted_binary_ensemble": evaluate_binary_model(
            y_bin, ens_bin_prob, "weighted_binary_ensemble", split_name, bin_thr, cfg.n_calibration_bins
        ),
    }

    multiclass_models = {
        "rf_multiclass": evaluate_multiclass_model(
            y_str, raw.rf_multiclass_probs, "rf_multiclass", split_name, cfg.n_calibration_bins
        ),
        "xgb_multiclass": evaluate_multiclass_model(
            y_str, raw.xgb_multiclass_probs, "xgb_multiclass", split_name, cfg.n_calibration_bins
        ),
        "weighted_multiclass_ensemble": evaluate_multiclass_model(
            y_str, ens_multi_prob, "weighted_multiclass_ensemble", split_name, cfg.n_calibration_bins
        ),
    }

    iso_metrics = evaluate_isolation_forest(
        y_bin,
        raw.isolation_forest_score,
        anomaly_threshold=policy.anomaly_score_threshold,
        split_name=split_name,
    )

    de_summary: dict[str, Any] | None = None
    if cfg.run_decision_engine_eval:
        de_summary = evaluate_with_decision_engine(
            model_manager=model_manager,
            X=X,
            y_labels=y_str,
            max_rows=cfg.max_decision_engine_eval_rows,
        )

    report = FullEvaluationReport(
        split_name=split_name,
        binary_models=binary_models,
        multiclass_models=multiclass_models,
        isolation_forest=iso_metrics,
        decision_engine_summary=de_summary,
    )
    target_checks = check_provisional_targets(report, cfg)
    return FullEvaluationReport(
        split_name=report.split_name,
        binary_models=report.binary_models,
        multiclass_models=report.multiclass_models,
        isolation_forest=report.isolation_forest,
        decision_engine_summary=report.decision_engine_summary,
        target_checks=target_checks,
        inference_latency=latency_stats,
    )
