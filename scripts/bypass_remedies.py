"""Can classical add-ons recover a held-out family that the supervised models miss (Bypass, TPR ~4%)?

python scripts/bypass_remedies.py --protocol family --seeds 0 1 2

For every fold of the protocol (so the cost on the *other* families is measured too) and seed:
  xgb          the supervised baseline (same settings as run_baselines.py)
  envelope     benign envelope: number of features outside the [0.1%, 99.9%] range of *benign training*
               flows (label-free; one-sided in neither direction)
  if_header    Isolation Forest fitted on benign training flows, header-byte features only
  if_all       Isolation Forest on all features (the baseline anomaly detector, for reference)
  xgb+envelope, xgb+if_header
               fusion: each score is turned into a benign tail probability using half of the benign
               validation flows (calibration half); the fused score is the smaller tail (max -log p)
Every detector's threshold is set on the *other* half of the benign validation flows (exact FPR, as in
src/eval/metrics.py), so no held-out attack information is used anywhere.
Writes results/leakage_paper/remedies/<dataset>/<protocol>/<fold>/<method>_seed<k>.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.run_baselines import cap_per_label, folds_for, impute  # noqa: E402
from src.baselines.models import REGISTRY, _signed_log  # noqa: E402
from src.data.config import REPO_ROOT  # noqa: E402
from src.data.features import load_feature_cache  # noqa: E402
from src.eval.metrics import evaluate  # noqa: E402


def tail_fn(calib: np.ndarray):
    """Benign tail probability P(score >= s) estimated on calibration benign scores (+1 smoothing)."""
    srt = np.sort(np.asarray(calib, np.float64))
    n = len(srt)

    def f(s):
        ge = n - np.searchsorted(srt, np.asarray(s, np.float64), side="left")
        return (ge + 1.0) / (n + 1.0)
    return f


def zscore_fn(calib: np.ndarray):
    """Robust z-score relative to calibration benign scores (median / IQR)."""
    c = np.asarray(calib, np.float64)
    med = np.median(c)
    iqr = np.subtract(*np.percentile(c, [75, 25])) or (np.std(c) or 1.0)
    return lambda s: (np.asarray(s, np.float64) - med) / iqr


class Envelope:
    def __init__(self, lo_q=0.001, hi_q=0.999):
        self.lo_q, self.hi_q = lo_q, hi_q

    def fit(self, Xb):
        self.lo = np.quantile(Xb, self.lo_q, axis=0)
        self.hi = np.quantile(Xb, self.hi_q, axis=0)
        return self

    def score(self, X):
        out = np.zeros(len(X), np.float32)
        for i in range(0, len(X), 100_000):
            B = X[i:i + 100_000]
            out[i:i + 100_000] = ((B < self.lo) | (B > self.hi)).sum(axis=1)
        return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="bccc-cpacket-cloud-ddos-2024")
    ap.add_argument("--protocol", default="family", choices=["family", "scenario", "extra"])
    ap.add_argument("--folds", nargs="*", default=None)
    ap.add_argument("--seeds", nargs="+", type=int, default=[0, 1, 2])
    ap.add_argument("--cap-per-label", type=int, default=50_000)
    ap.add_argument("--header-regex", default="header")
    ap.add_argument("--n-jobs", type=int, default=-1)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()

    proc = REPO_ROOT / "data" / "processed" / a.dataset
    c = load_feature_cache(proc)
    X_all, y_all, lab_all, cols = c["X"], c["is_attack"], c["label"], c["columns"]
    hdr = np.array([bool(re.search(a.header_regex, x)) for x in cols])
    print(f"header features ({hdr.sum()}): {[x for x, h in zip(cols, hdr) if h][:12]} ...")
    out_root = Path(a.out) if a.out else REPO_ROOT / "results" / "leakage_paper" / "remedies" / a.dataset
    split_root = REPO_ROOT / "data" / "splits" / a.dataset

    for fold, fdir in folds_for(split_root, a.protocol, a.folds):
        sp = {k: np.load(fdir / f"{k}.npy") for k in ("train", "val", "test")}
        unseen = np.isin(sp["test"], np.load(fdir / "test_unseen.npy"))
        for seed in a.seeds:
            if all((out_root / a.protocol / fold / f"{m}_seed{seed}.json").exists()
                   for m in ("xgb", "envelope", "if_header", "if_all", "xgb+envelope", "xgb+if_header")):
                print(f"skip {fold} seed{seed}")
                continue
            rng = np.random.default_rng(seed)
            tr = cap_per_label(sp["train"], lab_all, a.cap_per_label, rng)
            X_tr, X_va, X_te = impute(X_all[tr], X_all[sp["val"]], X_all[sp["test"]])
            y_tr, y_va, y_te = y_all[tr], y_all[sp["val"]], y_all[sp["test"]]
            vb = np.flatnonzero(y_va == 0)
            rng.shuffle(vb)
            cal, thr = vb[: len(vb) // 2], vb[len(vb) // 2:]
            Xb_tr = X_tr[y_tr == 0]
            t0 = time.time()
            s = {}  # method -> (val scores, test scores)
            m = REGISTRY["xgb"](seed).fit(X_tr, y_tr, X_va, y_va)
            s["xgb"] = (m.score(X_va), m.score(X_te))
            env = Envelope().fit(Xb_tr)
            s["envelope"] = (env.score(X_va), env.score(X_te))
            for name, mask in (("if_header", hdr), ("if_all", np.ones(len(cols), bool))):
                iso = IsolationForest(n_estimators=300, max_samples=256, n_jobs=a.n_jobs, random_state=seed)
                iso.fit(_signed_log(Xb_tr[:, mask]))
                s[name] = (-iso.score_samples(_signed_log(X_va[:, mask])),
                           -iso.score_samples(_signed_log(X_te[:, mask])))
            for other in ("envelope", "if_header"):
                fa, fb = tail_fn(s["xgb"][0][cal]), tail_fn(s[other][0][cal])
                za, zb = zscore_fn(s["xgb"][0][cal]), zscore_fn(s[other][0][cal])

                def fuse(i, other=other, fa=fa, fb=fb, za=za, zb=zb):
                    a_, b_ = s["xgb"][i], s[other][i]
                    main_ = -np.log(np.minimum(fa(a_), fb(b_)))
                    # beyond the calibration maximum every tail is 1/(n+1): break those ties by how far out the
                    # flow is (bounded below the smallest step of the main term, so the order is otherwise kept)
                    return main_ + 1e-9 * np.arcsinh(np.maximum(za(a_), zb(b_)))  # < 7e-7, below 1/n for n < 1.4M
                s[f"xgb+{other}"] = (fuse(0), fuse(1))
            for name, (sv, st) in s.items():
                res = evaluate(np.asarray(st), y_te, unseen, np.asarray(sv)[thr], labels=lab_all[sp["test"]])
                res.update({"dataset": a.dataset, "protocol": a.protocol, "fold": fold, "model": name,
                            "seed": seed, "n_train": int(len(tr)), "n_header_features": int(hdr.sum()),
                            "threshold_on": "half of benign validation (other half calibrates fusion)"})
                dst = out_root / a.protocol / fold / f"{name}_seed{seed}.json"
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(json.dumps(res, indent=2))
                print(f"{a.protocol}/{fold} {name} seed{seed}: tpr_unseen@0.01={res['tpr_unseen@0.01']:.3f} "
                      f"tpr_known@0.01={res['tpr_known@0.01']:.3f} fpr_test={res['fpr_test@0.01']:.4f}")
            print(f"{fold} seed{seed} done in {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    main()
