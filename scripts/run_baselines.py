"""Train and evaluate conventional baselines on saved splits.

python scripts/run_baselines.py --dataset bccc-cpacket-cloud-ddos-2024 --protocol family \
    --models logreg rf xgb mlp iforest --seeds 0 1 2

Needs: scripts/make_splits.py run first (writes data/splits/<dataset> and data/processed/<dataset>).
Results: one JSON per (protocol, fold, model, seed) in results/raw/<dataset>/, plus the per-flow scores
(test flows and benign validation flows) in results/scores/<dataset>/ for scripts/diagnose_baselines.py.
A run is skipped only when both its JSON and its scores exist, so older runs without scores are redone.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.baselines.models import REGISTRY, TAKES_PREP  # noqa: E402
from src.data.compact import COMPACT_FEATURES  # noqa: E402
from src.data.config import REPO_ROOT  # noqa: E402
from src.data.features import load_feature_cache  # noqa: E402
from src.eval.metrics import evaluate  # noqa: E402


def cap_per_label(idx: np.ndarray, labels: np.ndarray, cap: int | None, rng) -> np.ndarray:
    """Limit training rows per fine-grained label (stops TCP-BYPass-V1 / generic benign dominating)."""
    if not cap:
        return idx
    keep = []
    for lab in np.unique(labels[idx]):
        rows = idx[labels[idx] == lab]
        keep.append(rows if len(rows) <= cap else rng.choice(rows, cap, replace=False))
    return np.sort(np.concatenate(keep))


def impute(X_tr, *others):
    med = np.nanmedian(X_tr, axis=0)
    med = np.where(np.isnan(med), 0.0, med).astype(np.float32)
    out = []
    for A in (X_tr, *others):
        A = np.array(A, dtype=np.float32, copy=True)
        r, c = np.where(np.isnan(A))
        A[r, c] = med[c]
        out.append(A)
    return out


TRANSFORMS = ("raw", "slog", "quantile")


def fit_transform(kind: str, X_tr, *others, seed: int = 0):
    """Input transform for the model/transform sweep (transform sweep), fitted on the training rows only.
    raw = values as they are; slog = sign(x)*log1p(|x|); quantile = per-feature ranks mapped to a standard
    normal (QuantileTransformer). Scale-sensitive models standardize afterwards; trees see it as is."""
    if kind == "raw":
        return (X_tr, *others)
    if kind == "slog":
        return tuple((np.sign(A) * np.log1p(np.abs(A))).astype(np.float32) for A in (X_tr, *others))
    if kind == "quantile":
        from sklearn.preprocessing import QuantileTransformer
        qt = QuantileTransformer(n_quantiles=1000, output_distribution="normal", subsample=200_000,
                                 random_state=seed).fit(X_tr)
        return tuple(qt.transform(A).astype(np.float32) for A in (X_tr, *others))
    raise ValueError(kind)


def folds_for(split_root: Path, protocol: str, only: list[str] | None) -> list[tuple[str, Path]]:
    if protocol == "random":
        return [("all", split_root / "random")]
    base = split_root / protocol
    fs = sorted(p for p in base.iterdir() if p.is_dir())
    return [(p.name, p) for p in fs if not only or p.name in only]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="bccc-cpacket-cloud-ddos-2024")
    ap.add_argument("--protocol", choices=["random", "scenario", "family", "extra"], required=True,
                    help="extra = folds from scripts/make_extra_splits.py (e.g. day2)")
    ap.add_argument("--folds", nargs="*", default=None, help="subset of held-out groups")
    ap.add_argument("--models", nargs="+", default=["logreg", "rf", "xgb", "mlp", "iforest"])
    ap.add_argument("--seeds", nargs="+", type=int, default=[0, 1, 2])
    ap.add_argument("--cap-per-label", type=int, default=50_000, help="0 = no cap")
    ap.add_argument("--n-jobs", type=int, default=-1)
    ap.add_argument("--out", default=None)
    ap.add_argument("--scores-out", default=None, help="default: results/scores/<dataset>")
    ap.add_argument("--feature-set", default="raw",
                    help="raw (all features) | compact (the compact interpretable features of src/data/compact.py) | "
                         "cols:<regex> (only feature columns matching regex) | drop:<regex> (all but those)")
    ap.add_argument("--transforms", nargs="+", choices=TRANSFORMS, default=None,
                    help="input-transform sweep (transform sweep): each model is run once per transform, with its "
                         "built-in signed-log switched off; runs are named <model>~<transform>. "
                         "Default: none (each model's usual input, as in all earlier results)")
    a = ap.parse_args()

    proc = REPO_ROOT / "data" / "processed" / a.dataset
    cache = load_feature_cache(proc)
    X_all, y_all, lab_all = cache["X"], cache["is_attack"], cache["label"]
    suffix = ""
    if a.feature_set == "compact":
        col = {c: i for i, c in enumerate(cache["columns"])}
        X_all = np.asarray(X_all)[:, [col[f] for f in COMPACT_FEATURES if f in col]]
        suffix = "@compact"
    elif a.feature_set.split(":", 1)[0] in ("cols", "drop"):
        # Feature-group ablations, e.g. cols:iat = only inter-arrival-time features (leak audit)
        import re
        kind, rx = a.feature_set.split(":", 1)
        hit = np.array([bool(re.search(rx, c)) for c in cache["columns"]])
        keep = np.flatnonzero(hit if kind == "cols" else ~hit)
        if not len(keep):
            sys.exit(f"--feature-set {a.feature_set}: no columns left")
        print(f"{a.feature_set}: {len(keep)} of {len(hit)} columns")
        X_all = np.asarray(X_all)[:, keep]
        suffix = f"@{kind}-{re.sub(r'[^0-9a-zA-Z]+', '', rx)}"
    elif a.feature_set != "raw":
        sys.exit(f"unknown --feature-set {a.feature_set}")
    # resolve(): relative --out paths (as the sbatch scripts pass them) would break relative_to(REPO_ROOT) below
    out_root = Path(a.out).resolve() if a.out else REPO_ROOT / "results" / "raw" / a.dataset
    score_root = Path(a.scores_out).resolve() if a.scores_out else REPO_ROOT / "results" / "scores" / a.dataset
    split_root = REPO_ROOT / "data" / "splits" / a.dataset

    for fold, fdir in folds_for(split_root, a.protocol, a.folds):
        sp = {k: np.load(fdir / f"{k}.npy") for k in ("train", "val", "test")}
        unseen = np.isin(sp["test"], np.load(fdir / "test_unseen.npy")) if a.protocol != "random" else None
        for seed in a.seeds:
            rng = np.random.default_rng(seed)
            tr = cap_per_label(sp["train"], lab_all, a.cap_per_label, rng)
            base = impute(X_all[tr], X_all[sp["val"]], X_all[sp["test"]])
            cur, cur_tf = base, None
            y_tr, y_va, y_te = y_all[tr], y_all[sp["val"]], y_all[sp["test"]]
            for tf, name in [(t, m) for t in (a.transforms or [None]) for m in a.models]:
                run = name + suffix + (f"~{tf}" if tf else "")
                dst = out_root / a.protocol / fold / f"{run}_seed{seed}.json"
                sdst = score_root / a.protocol / fold / f"{run}_seed{seed}.npz"
                if dst.exists() and sdst.exists():
                    print(f"skip {dst}")
                    continue
                if tf != cur_tf:                      # runs are ordered by transform: each is fitted once
                    cur, cur_tf = (fit_transform(tf, *base, seed=seed) if tf else base), tf
                X_tr, X_va, X_te = cur
                kw = {"n_jobs": a.n_jobs} if name in ("rf", "iforest", "lgbm", "knn") else {}
                if tf and name in TAKES_PREP:
                    kw["prep"] = "none"
                model = REGISTRY[name](seed, **kw)
                t0 = time.time()
                model.fit(X_tr, y_tr, X_va, y_va)
                fit_s = time.time() - t0
                val_benign = model.score(X_va[y_va == 0])
                t0 = time.time()
                s_te = model.score(X_te)
                score_s = time.time() - t0
                res = evaluate(s_te, y_te, unseen, val_benign, labels=lab_all[sp["test"]])
                res.update({"dataset": a.dataset, "protocol": a.protocol, "fold": fold, "model": run, "feature_set": a.feature_set,
                            "transform": tf or "default", "base_model": name,
                            "epochs_run": getattr(model, "epochs_run", None),
                            "seed": seed, "n_train": int(len(tr)), "n_features": int(X_tr.shape[1]),
                            "device": getattr(model, "dev", None) or getattr(model, "params", {}).get("device", "cpu"),
                            "fit_seconds": round(fit_s, 2),
                            "score_us_per_flow": round(1e6 * score_s / max(len(X_te), 1), 3)})
                # Scores first: a JSON on disk then always has its scores next to it.
                sdst.parent.mkdir(parents=True, exist_ok=True)
                np.savez_compressed(sdst, test=np.asarray(s_te, np.float32),
                                    val_benign=np.asarray(val_benign, np.float32),
                                    test_idx=sp["test"].astype(np.int32))
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(json.dumps(res, indent=2))
                key = "tpr_unseen@0.01" if unseen is not None else "tpr@0.01"
                print(f"{a.protocol}/{fold} {run} seed{seed}: {key}={res[key]:.3f} auroc={res['auroc']:.4f} "
                      f"fit={fit_s:.0f}s")


if __name__ == "__main__":
    main()
