"""Shared metrics for every model (supervised and anomaly).

All detectors output an attack score (higher = more malicious). Operating points are set on
*validation benign* flows only, so no held-out attack information is used, and hit the target FPR
exactly on those flows (randomized tie-breaking, see operating_point).
"""
from __future__ import annotations

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

FPR_TARGETS = (0.01, 0.001)
THRESHOLD_RULE = "val-benign quantile, randomized ties (exact target FPR on validation)"


def operating_point(benign_val_scores: np.ndarray, fpr: float) -> tuple[float, float]:
    """Threshold t and tie weight w such that, on the benign validation flows,
    P(score > t) + w * P(score == t) equals `fpr` exactly.

    A plain quantile threshold misses the target whenever many flows share a score (tree ensembles
    and boosted models output few distinct values), which moved realized FPRs to 0.3-2% at a 1%
    target. Flagging flows that sit exactly on t with probability w is the randomized
    Neyman-Pearson test: it interpolates linearly between the two neighbouring points of the
    validation ROC curve, so every model is judged at the same FPR. Only benign validation flows
    are used, as before.
    """
    v = np.asarray(benign_val_scores, dtype=np.float64)
    v = v[np.isfinite(v)]
    if len(v) == 0:
        return float("inf"), 0.0
    k = fpr * len(v)                       # number of benign flows we may flag
    srt = np.sort(v)[::-1]                 # descending
    i = min(int(np.floor(k)), len(v) - 1)  # the k-th largest score sits on the boundary
    t = float(srt[i])
    above, at = float((v > t).sum()), float((v == t).sum())
    w = float(np.clip((k - above) / at, 0.0, 1.0)) if at else 0.0
    return t, w


def flag_prob(scores: np.ndarray, op: tuple[float, float]) -> np.ndarray:
    """Per-flow probability of being flagged at operating point `op` (1, w or 0)."""
    t, w = op
    s = np.asarray(scores)
    return np.where(s > t, 1.0, np.where(s == t, w, 0.0))


def threshold_at_fpr(benign_val_scores: np.ndarray, fpr: float) -> float:
    """Deprecated plain-quantile threshold, kept for old notebooks. Use operating_point()."""
    return float(np.quantile(benign_val_scores, 1.0 - fpr))


def _macro_f1_expected(y: np.ndarray, p: np.ndarray) -> float:
    """Macro-F1 from expected confusion counts under the randomized decision."""
    f1 = []
    for pos_lab, prob in ((1, p), (0, 1.0 - p)):
        pos = y == pos_lab
        tp, fp, fn = prob[pos].sum(), prob[~pos].sum(), (1.0 - prob[pos]).sum()
        f1.append(2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0)
    return float(np.mean(f1))


def _safe(fn, *a):
    try:
        return float(fn(*a))
    except ValueError:
        return float("nan")


def evaluate(scores: np.ndarray, is_attack: np.ndarray, unseen_mask: np.ndarray | None,
             benign_val_scores: np.ndarray, labels: np.ndarray | None = None) -> dict:
    """scores/is_attack/unseen_mask/labels are aligned with the test set.
    unseen_mask marks attack flows of the held-out group (None for the random split).
    labels (fine-grained, optional) adds `by_label`: the share of each label's flows flagged at each
    FPR target. That is the detection rate for attack labels and the false-positive rate for benign ones."""
    y = is_attack.astype(int)
    benign = y == 0
    out = {"n_test": int(len(y)), "n_benign": int(benign.sum()), "n_attack": int(y.sum()),
           "auroc": _safe(roc_auc_score, y, scores),
           "pr_auc": _safe(average_precision_score, y, scores)}
    if unseen_mask is not None:
        known = (y == 1) & ~unseen_mask
        m_u = benign | unseen_mask
        out.update({"n_unseen": int(unseen_mask.sum()), "n_known": int(known.sum()),
                    "auroc_unseen": _safe(roc_auc_score, y[m_u], scores[m_u]),
                    "pr_auc_unseen": _safe(average_precision_score, y[m_u], scores[m_u])})
    for fpr in FPR_TARGETS:
        op = operating_point(benign_val_scores, fpr)
        p = flag_prob(scores, op)
        tag = f"{fpr:g}"
        out[f"fpr_test@{tag}"] = float(p[benign].mean())
        out[f"tpr@{tag}"] = float(p[y == 1].mean()) if y.sum() else float("nan")
        out[f"macro_f1@{tag}"] = _macro_f1_expected(y, p)
        if unseen_mask is not None:
            # Zero-Day Detection Rate (Sarhan et al. 2023) at a fixed benign FPR
            out[f"tpr_unseen@{tag}"] = float(p[unseen_mask].mean()) if unseen_mask.any() else float("nan")
            out[f"tpr_known@{tag}"] = float(p[known].mean()) if known.any() else float("nan")
    out["threshold_rule"] = THRESHOLD_RULE
    if labels is not None:
        ops = {f"{f:g}": operating_point(benign_val_scores, f) for f in FPR_TARGETS}
        out["by_label"] = {}
        for lab in np.unique(labels):
            m = labels == lab
            out["by_label"][str(lab)] = {"n": int(m.sum()),
                                         **{f"flag@{t}": float(flag_prob(scores[m], op).mean()) for t, op in ops.items()}}
    return out
