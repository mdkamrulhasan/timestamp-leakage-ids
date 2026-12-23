"""Bootstrap confidence intervals for detection rate at a fixed benign FPR.

Shared by every model so that supervised and anomaly detectors get identical
uncertainty estimates. Paired comparisons work because replicates are drawn with the
same random indices whenever the inputs have the same lengths and `seed`:

    p_a, reps_a = bootstrap_tpr(pos_a, val_a, 0.01)
    p_b, reps_b = bootstrap_tpr(pos_b, val_b, 0.01)
    lo, hi = ci(reps_a - reps_b)          # paired difference, model A minus model B
"""
from __future__ import annotations

import numpy as np

from .metrics import flag_prob, operating_point


def bootstrap_tpr(pos_scores: list[np.ndarray], val_benign: list[np.ndarray], fpr: float,
                  n_boot: int = 1000, seed: int = 0) -> tuple[float, np.ndarray]:
    """Detection rate of positive flows at the threshold giving `fpr` on benign validation flows.

    pos_scores / val_benign hold one array per training seed, aligned across seeds (same flows,
    same order). Each replicate resamples the positive flows *and* the benign validation flows
    (so threshold uncertainty is included), applies the same indices to every training seed and
    averages over seeds. Returns (point estimate, replicate array).
    """
    pos, val = np.stack(pos_scores), np.stack(val_benign)
    # Operating points hit `fpr` exactly on the benign validation flows (randomized ties), as in
    # src/eval/metrics.evaluate, so point estimates match the per-run JSONs.
    point = float(np.mean([flag_prob(p, operating_point(v, fpr)).mean() for p, v in zip(pos, val)]))
    rng = np.random.default_rng(seed)
    n_p, n_v = pos.shape[1], val.shape[1]
    reps = np.empty(n_boot)
    for b in range(n_boot):
        ip = rng.integers(0, n_p, n_p)
        iv = rng.integers(0, n_v, n_v)
        reps[b] = np.mean([flag_prob(p[ip], operating_point(v[iv], fpr)).mean() for p, v in zip(pos, val)])
    return point, reps


def ci(reps: np.ndarray, alpha: float = 0.05) -> tuple[float, float]:
    lo, hi = np.percentile(reps, [100 * alpha / 2, 100 * (1 - alpha / 2)])
    return float(lo), float(hi)
