"""Honest end-to-end operational and conventional evaluation accounting for NetSentinel AI 2.0.

Guarantees exact flow conservation (every flow in N is accounted for) and strictly
separates direct packet-level ML detections from session-context-inherited correlations.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Sequence

from detection.contracts import DetectionResult
from detection.schema import Verdict


def _safe_ratio(num: int, den: int) -> float | None:
    if den <= 0:
        return None
    return round(float(num) / float(den), 6)


def _safe_f1(prec: float | None, rec: float | None) -> float | None:
    if prec is None or rec is None or (prec + rec) <= 0.0:
        return None
    return round((2.0 * prec * rec) / (prec + rec), 6)


@dataclass(frozen=True)
class OperationalEvaluationReport:
    """Complete denominator-preserving evaluation breakdown separating ML vs session correlation."""

    scenario_name: str
    total_flows: int
    positive_support: int
    negative_support: int
    ood_true_support: int
    excluded_total: int

    # Strictly resolved (MALICIOUS vs NORMAL) flow outcomes
    tp_total: int
    tp_direct_ml: int
    tp_session_inherited: int
    fp_resolved: int
    fn_normal_verdict: int
    tn_resolved: int
    tn_direct: int
    tn_session_inherited: int

    # Non-attack/non-normal abstentions & gates (never silently dropped)
    uncertain_on_positive: int
    ood_on_positive: int
    unusual_on_positive: int
    excluded_on_positive: int

    uncertain_on_negative: int
    ood_on_negative: int
    unusual_on_negative: int
    excluded_on_negative: int

    malicious_on_ood_true: int
    non_malicious_on_ood_true: int

    # Metric Suite A: Conventional binary metrics on resolved (MALICIOUS or NORMAL) predictions only
    conventional_evaluated_count: int
    conventional_excluded_abstain_count: int
    conventional_precision: float | None
    conventional_recall: float | None
    conventional_f1: float | None
    conventional_fpr: float | None

    # Metric Suite B: End-to-end operational metrics on full N denominator (abstain on + counts as miss)
    operational_fn_total: int
    operational_precision: float | None
    operational_recall: float | None
    operational_f1: float | None
    operational_fpr: float | None

    # Metric Suite C: Strict packet-level direct ML recall (never counts inherited session context as independent ML)
    direct_ml_recall: float | None
    direct_ml_precision: float | None
    direct_ml_f1: float | None
    session_inherited_share_of_tp: float | None

    # Operational negative handling (explicitly accounts for every NORMAL flow)
    negative_non_normal_abstain: int
    negative_exact_normal_rate: float | None
    negative_non_normal_rate: float | None

    verdict_by_true_label: dict[str, dict[str, int]] = field(default_factory=dict)
    detection_origin_counts: dict[str, int] = field(default_factory=dict)
    session_context_counts: dict[str, int] = field(default_factory=dict)
    category_exact_tp: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_name": self.scenario_name,
            "total_flows": self.total_flows,
            "positive_support": self.positive_support,
            "negative_support": self.negative_support,
            "ood_true_support": self.ood_true_support,
            "excluded_total": self.excluded_total,
            "tp_total": self.tp_total,
            "tp_direct_ml": self.tp_direct_ml,
            "tp_session_inherited": self.tp_session_inherited,
            "fp_resolved": self.fp_resolved,
            "fn_normal_verdict": self.fn_normal_verdict,
            "tn_resolved": self.tn_resolved,
            "tn_direct": self.tn_direct,
            "tn_session_inherited": self.tn_session_inherited,
            "uncertain_on_positive": self.uncertain_on_positive,
            "ood_on_positive": self.ood_on_positive,
            "unusual_on_positive": self.unusual_on_positive,
            "excluded_on_positive": self.excluded_on_positive,
            "uncertain_on_negative": self.uncertain_on_negative,
            "ood_on_negative": self.ood_on_negative,
            "unusual_on_negative": self.unusual_on_negative,
            "excluded_on_negative": self.excluded_on_negative,
            "malicious_on_ood_true": self.malicious_on_ood_true,
            "non_malicious_on_ood_true": self.non_malicious_on_ood_true,
            "conventional_evaluated_count": self.conventional_evaluated_count,
            "conventional_excluded_abstain_count": self.conventional_excluded_abstain_count,
            "conventional_precision": self.conventional_precision,
            "conventional_recall": self.conventional_recall,
            "conventional_f1": self.conventional_f1,
            "conventional_fpr": self.conventional_fpr,
            "operational_fn_total": self.operational_fn_total,
            "operational_precision": self.operational_precision,
            "operational_recall": self.operational_recall,
            "operational_f1": self.operational_f1,
            "operational_fpr": self.operational_fpr,
            "direct_ml_recall": self.direct_ml_recall,
            "direct_ml_precision": self.direct_ml_precision,
            "direct_ml_f1": self.direct_ml_f1,
            "session_inherited_share_of_tp": self.session_inherited_share_of_tp,
            "negative_non_normal_abstain": self.negative_non_normal_abstain,
            "negative_exact_normal_rate": self.negative_exact_normal_rate,
            "negative_non_normal_rate": self.negative_non_normal_rate,
            "verdict_by_true_label": self.verdict_by_true_label,
            "detection_origin_counts": self.detection_origin_counts,
            "session_context_counts": self.session_context_counts,
            "category_exact_tp": self.category_exact_tp,
        }


def evaluate_operational_flows(
    *,
    scenario_name: str,
    true_labels: Sequence[str],
    results: Sequence[DetectionResult],
    excluded_labels: Sequence[str] = (),
) -> OperationalEvaluationReport:
    """Compute denominator-verified evaluation metrics across every submitted flow."""
    if len(true_labels) != len(results):
        raise ValueError(f"Length mismatch: {len(true_labels)} true_labels vs {len(results)} results.")

    pos_sup = neg_sup = ood_sup = 0
    tp_dir = tp_inh = fp_res = fn_norm = tn_dir = tn_inh = 0
    unc_pos = ood_pos = unu_pos = 0
    unc_neg = ood_neg = unu_neg = 0
    mal_ood = nonmal_ood = cat_exact_tp = 0

    verdict_by_lbl: dict[str, Counter[str]] = {}
    origin_counts: Counter[str] = Counter()
    ctx_counts: Counter[str] = Counter()

    for y_raw, res in zip(true_labels, results):
        y_t = str(y_raw)
        v = res.verdict
        origin = getattr(res.decision_breakdown, "detection_origin", None) or (
            "session_context_inherited"
            if res.decision_breakdown.session_context_status == "inherited_session"
            else "direct_ml"
        )
        ctx_st = res.decision_breakdown.session_context_status or "direct"
        origin_counts[origin] += 1
        ctx_counts[ctx_st] += 1
        verdict_by_lbl.setdefault(y_t, Counter())[v.value] += 1

        is_inherited = (origin == "session_context_inherited") or (ctx_st == "inherited_session")

        if y_t == "UNKNOWN_OOD":
            ood_sup += 1
            if v is Verdict.MALICIOUS:
                mal_ood += 1
            else:
                nonmal_ood += 1
        elif y_t == "NORMAL":
            neg_sup += 1
            if v is Verdict.MALICIOUS:
                fp_res += 1
            elif v is Verdict.NORMAL:
                if is_inherited:
                    tn_inh += 1
                else:
                    tn_dir += 1
            elif v is Verdict.UNCERTAIN_REVIEW:
                unc_neg += 1
            elif v is Verdict.UNKNOWN_OOD:
                ood_neg += 1
            elif v is Verdict.UNUSUAL_BEHAVIOUR:
                unu_neg += 1
        else:
            pos_sup += 1
            if v is Verdict.MALICIOUS:
                if is_inherited:
                    tp_inh += 1
                else:
                    tp_dir += 1
                if (res.attack_category or "NONE") == y_t:
                    cat_exact_tp += 1
            elif v is Verdict.NORMAL:
                fn_norm += 1
            elif v is Verdict.UNCERTAIN_REVIEW:
                unc_pos += 1
            elif v is Verdict.UNKNOWN_OOD:
                ood_pos += 1
            elif v is Verdict.UNUSUAL_BEHAVIOUR:
                unu_pos += 1

    excl_pos = excl_neg = excl_ood = 0
    for y_raw in excluded_labels:
        y_t = str(y_raw)
        verdict_by_lbl.setdefault(y_t, Counter())["EXCLUDED"] += 1
        origin_counts["excluded"] += 1
        if y_t == "UNKNOWN_OOD":
            ood_sup += 1
            excl_ood += 1
        elif y_t == "NORMAL":
            neg_sup += 1
            excl_neg += 1
        else:
            pos_sup += 1
            excl_pos += 1

    excluded_total = len(excluded_labels)
    total_n = len(results) + excluded_total
    tp_total = tp_dir + tp_inh
    tn_resolved = tn_dir + tn_inh
    op_fn_total = fn_norm + unc_pos + ood_pos + unu_pos + excl_pos
    neg_non_normal = unc_neg + ood_neg + unu_neg + excl_neg

    # Strict invariant: every single flow in N must map to exactly one mutually exclusive cell
    accounted_n = (
        tp_total
        + fp_res
        + op_fn_total
        + tn_resolved
        + neg_non_normal
        + mal_ood
        + nonmal_ood
        + excl_ood
    )
    if accounted_n != total_n or (pos_sup + neg_sup + ood_sup) != total_n:
        raise AssertionError(
            f"Evaluation conservation violation in '{scenario_name}': accounted={accounted_n}, "
            f"supports={pos_sup + neg_sup + ood_sup}, total_n={total_n}"
        )

    conv_eval_n = tp_total + fp_res + fn_norm + tn_resolved
    conv_abstain = unc_pos + ood_pos + unu_pos + unc_neg + ood_neg + unu_neg + excluded_total
    conv_prec = _safe_ratio(tp_total, tp_total + fp_res)
    conv_rec = _safe_ratio(tp_total, tp_total + fn_norm)
    conv_f1 = _safe_f1(conv_prec, conv_rec)
    conv_fpr = _safe_ratio(fp_res, fp_res + tn_resolved)

    op_prec = _safe_ratio(tp_total, tp_total + fp_res + mal_ood)
    op_rec = _safe_ratio(tp_total, pos_sup)
    op_f1 = _safe_f1(op_prec, op_rec)
    op_fpr = _safe_ratio(fp_res, neg_sup)

    dir_prec = _safe_ratio(tp_dir, tp_dir + fp_res)
    dir_rec = _safe_ratio(tp_dir, pos_sup)
    dir_f1 = _safe_f1(dir_prec, dir_rec)

    return OperationalEvaluationReport(
        scenario_name=scenario_name,
        total_flows=total_n,
        positive_support=pos_sup,
        negative_support=neg_sup,
        ood_true_support=ood_sup,
        excluded_total=excluded_total,
        tp_total=tp_total,
        tp_direct_ml=tp_dir,
        tp_session_inherited=tp_inh,
        fp_resolved=fp_res,
        fn_normal_verdict=fn_norm,
        tn_resolved=tn_resolved,
        tn_direct=tn_dir,
        tn_session_inherited=tn_inh,
        uncertain_on_positive=unc_pos,
        ood_on_positive=ood_pos,
        unusual_on_positive=unu_pos,
        excluded_on_positive=excl_pos,
        uncertain_on_negative=unc_neg,
        ood_on_negative=ood_neg,
        unusual_on_negative=unu_neg,
        excluded_on_negative=excl_neg,
        malicious_on_ood_true=mal_ood,
        non_malicious_on_ood_true=nonmal_ood,
        conventional_evaluated_count=conv_eval_n,
        conventional_excluded_abstain_count=conv_abstain,
        conventional_precision=conv_prec,
        conventional_recall=conv_rec,
        conventional_f1=conv_f1,
        conventional_fpr=conv_fpr,
        operational_fn_total=op_fn_total,
        operational_precision=op_prec,
        operational_recall=op_rec,
        operational_f1=op_f1,
        operational_fpr=op_fpr,
        direct_ml_recall=dir_rec,
        direct_ml_precision=dir_prec,
        direct_ml_f1=dir_f1,
        session_inherited_share_of_tp=_safe_ratio(tp_inh, tp_total),
        negative_non_normal_abstain=neg_non_normal,
        negative_exact_normal_rate=_safe_ratio(tn_resolved, neg_sup),
        negative_non_normal_rate=_safe_ratio(neg_non_normal, neg_sup),
        verdict_by_true_label={k: dict(v) for k, v in verdict_by_lbl.items()},
        detection_origin_counts=dict(origin_counts),
        session_context_counts=dict(ctx_counts),
        category_exact_tp=cat_exact_tp,
    )


__all__ = [
    "OperationalEvaluationReport",
    "evaluate_operational_flows",
]
