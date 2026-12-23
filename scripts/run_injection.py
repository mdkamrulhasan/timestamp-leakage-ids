"""Injection study: controlled sentinel injection into the fixed data (src/data/inject.py explains the modes).

python scripts/run_injection.py --protocol family --rates 0 0.01 0.05 0.2 0.69 1 --models logreg rf xgb mlp iforest
python scripts/run_injection.py --protocol extra --folds day2 --overlap after ...

Uses the splits and feature cache of the fixed data (make_splits.py) plus data/processed/<dataset>/timestamp.npy
(save_timestamps.py). Replay mode also needs the leaky cache (--leaky-dataset).

Schedule overlap (--overlap):
  inside  the usual splits: benign training flows span the whole capture, so the held-out attack's time window
          lies inside the training period (benign flows from the same minutes are in training).
  after   training and validation keep only flows captured before the held-out attack starts (0.5th percentile
          of its timestamps); the test set is unchanged. The held-out attack's sentinel values then lie beyond
          every training value, as in a deployment that meets a new attack later. Meaningful for folds whose
          held-out attacks come late in the capture (extra/day2); a fold left with no attack flows in training
          is skipped.

One JSON per (fold, rate, model, seed) under results/experiments/injection/<dataset>/<mode>-<overlap>/<protocol>/<fold>/.
Resumable: existing JSONs are skipped.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.run_baselines import cap_per_label, folds_for, impute  # noqa: E402
from src.baselines.models import REGISTRY  # noqa: E402
from src.data.config import REPO_ROOT  # noqa: E402
from src.data.features import load_feature_cache  # noqa: E402
from src.data.inject import eligible_rows, inject, injection_mask, sentinel_columns  # noqa: E402
from src.eval.metrics import evaluate  # noqa: E402


def rate_tag(r: float) -> str:
    return f"p{100 * r:g}".replace(".", "_")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="bccc-cpacket-cloud-ddos-2024", help="the FIXED data")
    ap.add_argument("--leaky-dataset", default=None, help="default: <dataset>-leaky (replay mode only)")
    ap.add_argument("--protocol", choices=["random", "family", "scenario", "extra"], required=True)
    ap.add_argument("--folds", nargs="*", default=None)
    ap.add_argument("--mode", choices=["synthetic", "replay"], default="synthetic")
    ap.add_argument("--overlap", choices=["inside", "after"], default="inside")
    ap.add_argument("--rates", nargs="+", type=float, default=[0, 0.01, 0.05, 0.2, 0.69, 1.0])
    ap.add_argument("--models", nargs="+", default=["logreg", "rf", "xgb", "mlp", "iforest"])
    ap.add_argument("--seeds", nargs="+", type=int, default=[0, 1, 2])
    ap.add_argument("--cap-per-label", type=int, default=50_000)
    ap.add_argument("--n-jobs", type=int, default=-1)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    if a.overlap == "after" and a.protocol == "random":
        sys.exit("--overlap after needs a holdout protocol")

    proc = REPO_ROOT / "data" / "processed" / a.dataset
    cache = load_feature_cache(proc)
    X_all, y_all, lab_all, cols = cache["X"], cache["is_attack"], cache["label"], cache["columns"]
    N = len(y_all)
    scols = sentinel_columns(cols)
    print(f"sentinel columns ({len(scols)}): {', '.join(cols[i] for i in scols)}")
    ts_path = proc / "timestamp.npy"
    ts = np.load(ts_path) if ts_path.exists() else None
    if ts is not None and len(ts) != N:
        sys.exit(f"{ts_path} has {len(ts):,} rows, cache has {N:,}: rerun save_timestamps.py")
    if (a.mode == "synthetic" or a.overlap == "after") and ts is None:
        sys.exit(f"missing {ts_path}: run scripts/save_timestamps.py first")
    X_leaky = lcols = elig = None
    if a.mode == "replay":
        lname = a.leaky_dataset or f"{a.dataset}-leaky"
        lc = load_feature_cache(REPO_ROOT / "data" / "processed" / lname)
        if not np.array_equal(lc["label"], lab_all):
            sys.exit(f"{lname} rows are not aligned with {a.dataset}")
        X_leaky = lc["X"]
        pos = {c: i for i, c in enumerate(lc["columns"])}
        lcols = np.array([pos[cols[i]] for i in scols])
        elig = eligible_rows(X_leaky, lcols)
        print(f"replay: {elig.mean():.1%} of flows carry the sentinel in {lname} "
              f"(benign {elig[y_all == 0].mean():.1%}, attack {elig[y_all == 1].mean():.1%})")

    out_root = Path(a.out) if a.out else REPO_ROOT / "results" / "experiments" / "injection" / a.dataset
    out_root = out_root / f"{a.mode}-{a.overlap}"
    split_root = REPO_ROOT / "data" / "splits" / a.dataset
    rates = sorted(set(a.rates))

    for fold, fdir in folds_for(split_root, a.protocol, a.folds):
        sp = {k: np.load(fdir / f"{k}.npy") for k in ("train", "val", "test")}
        held = np.load(fdir / "test_unseen.npy") if a.protocol != "random" else None
        unseen = np.isin(sp["test"], held) if held is not None else None
        t0 = None
        if a.overlap == "after":
            t0 = float(np.nanquantile(ts[held], 0.005))
            for k in ("train", "val"):
                sp[k] = sp[k][np.isfinite(ts[sp[k]]) & (ts[sp[k]] < t0)]
            n_att = int(y_all[sp["train"]].sum())
            print(f"{a.protocol}/{fold}: after {t0:.0f}: train {len(sp['train']):,} ({n_att:,} attack), "
                  f"val {len(sp['val']):,}")
            if n_att == 0 or y_all[sp["val"]].sum() == 0 or (y_all[sp["val"]] == 0).sum() == 0:
                print(f"skip {fold}: no attack (or no benign) flows before the held-out attack")
                continue
        for seed in a.seeds:
            rng = np.random.default_rng(seed)
            tr = cap_per_label(sp["train"], lab_all, a.cap_per_label, rng)
            y_tr, y_va, y_te = y_all[tr], y_all[sp["val"]], y_all[sp["test"]]
            for rate in rates:
                todo = [m for m in a.models
                        if not (out_root / a.protocol / fold / f"{m}_{rate_tag(rate)}_seed{seed}.json").exists()]
                if not todo:
                    print(f"skip {a.protocol}/{fold} {rate_tag(rate)} seed{seed}")
                    continue
                mask = injection_mask(N, rate, seed, eligible=elig)
                parts, n_inj = [], {}
                for k, rows in (("train", tr), ("val", sp["val"]), ("test", sp["test"])):
                    Xr = np.array(X_all[rows], dtype=np.float32)
                    n_inj[k] = inject(Xr, rows, mask, scols, mode=a.mode, ts=ts, X_leaky=X_leaky, leaky_cols=lcols)
                    parts.append(Xr)
                X_tr, X_va, X_te = impute(*parts)
                inj_info = {"rate": rate, "rate_realized": round(float(mask.mean()), 5), "mode": a.mode,
                            "overlap": a.overlap, "t_after": t0, "n_injected": n_inj,
                            "injected_share_train_attack": round(float(mask[tr][y_tr == 1].mean()), 4),
                            "injected_share_train_benign": round(float(mask[tr][y_tr == 0].mean()), 4)}
                if unseen is not None:
                    inj_info["injected_share_unseen"] = round(float(mask[sp["test"]][unseen].mean()), 4)
                for name in todo:
                    dst = out_root / a.protocol / fold / f"{name}_{rate_tag(rate)}_seed{seed}.json"
                    kw = {"n_jobs": a.n_jobs} if name in ("rf", "iforest", "lgbm", "knn") else {}
                    model = REGISTRY[name](seed, **kw)
                    t1 = time.time()
                    model.fit(X_tr, y_tr, X_va, y_va)
                    fit_s = time.time() - t1
                    s_te = model.score(X_te)
                    res = evaluate(s_te, y_te, unseen, model.score(X_va[y_va == 0]), labels=lab_all[sp["test"]])
                    res.update({"dataset": a.dataset, "protocol": a.protocol, "fold": fold, "model": name,
                                "seed": seed, "n_train": int(len(tr)), "n_features": int(X_tr.shape[1]),
                                "fit_seconds": round(fit_s, 2), **inj_info})
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_text(json.dumps(res, indent=2))
                    key = "tpr_unseen@0.01" if unseen is not None else "tpr@0.01"
                    print(f"{a.mode}-{a.overlap} {a.protocol}/{fold} {name} {rate_tag(rate)} seed{seed}: "
                          f"{key}={res[key]:.3f} auroc={res['auroc']:.4f} fit={fit_s:.0f}s")


if __name__ == "__main__":
    main()
