"""Why do two detectors react to the timestamp leak the way they do? (paper Section 6)

  python scripts/diag_sentinel.py lr  --folds ddos portscan     # LR on BCCC-CIC-IDS2017
  python scripts/diag_sentinel.py knn --folds bypass            # k-NN on Cloud-DDoS-2024, per input transform

The leak ("sentinel") tells a model two things: *that* a direction has one packet (presence) and *when* the flow
was captured (time). Each run trains the same model, on the same rows, on a view of the data that keeps only
part of this:
  leaky      features as released                               presence + time
  fixed      sentinel repaired, as in every "fixed" result      neither
  const      every sentinel value set to one capture time       presence at the leaky scale, no time
  shuffled   each sentinel flow gets the time of a random       presence, and times that vary but say nothing
             sentinel training flow
  flags      fixed + one 0/1 column per direction group         presence only, as 3 ordinary features
  only-all, only-fwd, only-bwd   sentinel kept in one direction group, repaired in the others (LR)
  no-iat     all inter-arrival-time columns dropped (LR)

`leaky` and `fixed` repeat existing runs (leak grid for LR, transform sweep for k-NN); summarize_diag_sentinel.py checks that they match.

Extra output per run ("diag" in the JSON):
  LR   mean contribution (coefficient x standardized value) of each feature group to the logit, per class and for
       the top 1% of benign validation flows, which set the threshold; and detection when the trained model is
       given the repaired features ("on_fixed_inputs"), which separates learned weights from sentinel values.
  kNN  for sampled test flows: share of attack neighbours, share of neighbours with the same sentinel pattern,
       capture-time distance to the neighbours, share of the squared distance due to the sentinel columns.

Results: results/experiments/diag_sentinel/<lr|knn>/<fold>/<view>[~<transform>]_seed<s>.json. Existing files are skipped.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.run_baselines import TRANSFORMS, cap_per_label, fit_transform, folds_for, impute  # noqa: E402
from src.baselines.models import KNN, LogReg  # noqa: E402
from src.data.config import REPO_ROOT  # noqa: E402
from src.data.features import load_feature_cache  # noqa: E402
from src.data.inject import EPOCH_HI, EPOCH_LO, sentinel_columns  # noqa: E402
from src.eval.metrics import evaluate, flag_prob, operating_point  # noqa: E402

GROUPS = ("all", "fwd", "bwd")
SETUPS = {
    "lr": {"leaky": "bccc-cic-ids2017-grid-leaky", "fixed": "bccc-cic-ids2017-grid-fixed", "cap": 200_000,
           "folds": ["ddos", "portscan"],
           "views": ["leaky", "fixed", "const", "shuffled", "flags", "only-all", "only-fwd", "only-bwd", "no-iat"]},
    "knn": {"leaky": "bccc-cpacket-cloud-ddos-2024-leaky", "fixed": "bccc-cpacket-cloud-ddos-2024", "cap": 50_000,
            "folds": ["syn", "ack_rst", "bypass", "misc", "random"],
            "views": ["leaky", "fixed", "const", "shuffled", "flags"]},
}
VIEWS = SETUPS["lr"]["views"]


def group_of(col: str) -> str:
    return "fwd" if col.startswith("fwd_") else "bwd" if col.startswith("bwd_") else "all"


def load_pair(leaky: str, fixed: str) -> dict:
    """Both copies of a dataset, with columns matched by name (row alignment is checked on the labels)."""
    proc = REPO_ROOT / "data" / "processed"
    L, F = load_feature_cache(proc / leaky), load_feature_cache(proc / fixed)
    if not np.array_equal(L["label"], F["label"]):
        sys.exit(f"{leaky} and {fixed} are not row-aligned")
    if sorted(L["columns"]) != sorted(F["columns"]):
        sys.exit(f"{leaky} and {fixed} have different columns: {set(L['columns']) ^ set(F['columns'])}")
    # The capture window recorded with the fix. inject.EPOCH_LO is after July 2017, so it is only the fallback for
    # Cloud-DDoS-2024, whose fixed copy has no fix.json.
    fix_file = proc / fixed / "fix.json"
    fix = json.loads(fix_file.read_text()) if fix_file.exists() else {"lo": EPOCH_LO, "hi": EPOCH_HI}
    t = next((np.load(p) for d in (fixed, leaky) for n in ("time.npy", "timestamp.npy")
              if (p := proc / d / n).exists()), None)
    pos = {c: i for i, c in enumerate(F["columns"])}
    return {"L": L, "F": F, "to_leaky_order": np.array([pos[c] for c in L["columns"]]), "columns": L["columns"],
            "sent": sentinel_columns(L["columns"]), "lo": float(fix["lo"]), "hi": float(fix["hi"]), "time": t}


class Rows:
    """The leaky and fixed values of some rows, and where the sentinel sits in them."""

    def __init__(self, pair: dict, idx: np.ndarray):
        self.L = np.array(pair["L"]["X"][idx], dtype=np.float32)
        self.F = np.asarray(pair["F"]["X"][idx], dtype=np.float32)[:, pair["to_leaky_order"]]
        self.sent = pair["sent"]
        V = self.L[:, self.sent]
        self.M = (V >= pair["lo"]) & (V <= pair["hi"])                        # rows x sentinel columns
        self.t = np.where(self.M, V, -np.inf).max(axis=1)                      # -inf: no sentinel in this flow
        g = np.array([group_of(pair["columns"][j]) for j in self.sent])
        self.group_cols = g
        self.flags = np.stack([self.M[:, g == k].any(axis=1) if (g == k).any() else np.zeros(len(V), bool)
                               for k in GROUPS], axis=1)                      # rows x 3

    @property
    def has(self) -> np.ndarray:
        return self.flags.any(axis=1)


def make_view(view: str, r: Rows, columns: list[str], const: float, pool: np.ndarray, seed: int):
    """Feature matrix of `view` for the rows `r`, and its column names."""
    if view == "leaky":
        return r.L, columns
    if view == "fixed":
        return r.F, columns
    if view == "flags":
        return np.hstack([r.F, r.flags.astype(np.float32)]), columns + [f"sentinel_flag_{g}" for g in GROUPS]
    if view == "no-iat":
        keep = [j for j, c in enumerate(columns) if "iat" not in c]
        return r.F[:, keep], [columns[j] for j in keep]
    if view in ("const", "shuffled"):
        X, S = r.L.copy(), r.L[:, r.sent]
        v = (np.full(len(S), const) if view == "const"
             else np.random.default_rng(20_000 + seed).choice(pool, len(S)))
        X[:, r.sent] = np.where(r.M, v[:, None], S).astype(np.float32)
        return X, columns
    if view.startswith("only-"):
        X = r.F.copy()
        cols = r.sent[r.group_cols == view.split("-", 1)[1]]
        X[:, cols] = r.L[:, cols]
        return X, columns
    raise ValueError(view)


def feature_group(col: str) -> str:
    if col.startswith("sentinel_flag_"):
        return f"flag_{col.rsplit('_', 1)[1]}"
    if "iat" not in col:
        return "not_iat"
    try:
        sentinel_columns([col])
    except ValueError:
        return "other_iat"
    return f"sentinel_cols_{group_of(col)}"


def lr_diag(model: LogReg, X_va, y_va, X_te, lab_te, has_va, has_te, cols, X_va_fix, X_te_fix) -> dict:
    """Which feature groups move each class across the threshold."""
    sc, lr = model.m[0], model.m[1]
    w = lr.coef_[0]
    groups = np.array([feature_group(c) for c in cols])
    names = sorted(set(groups))

    def contrib(X):                       # rows x groups; sums to logit - intercept (computed in chunks)
        out = np.empty((len(X), len(names)))
        for i in range(0, len(X), 100_000):
            C = sc.transform(model.f(X[i:i + 100_000])) * w
            out[i:i + 100_000] = np.stack([C[:, groups == g].sum(axis=1) for g in names], axis=1)
        return out

    def row(C, has):
        return {"n": int(len(C)), "sentinel_share": float(has.mean()), "logit": float(C.sum(1).mean() + b),
                "groups": dict(zip(names, map(float, C.mean(0))))}

    b = float(lr.intercept_[0])
    C_va, C_te = contrib(X_va), contrib(X_te)
    ben = y_va == 0
    z = C_va[ben].sum(1) + b
    op = operating_point(z, 0.01)
    top = z >= op[0]
    # Benign flows are the reference for every class: "groups" minus benign_val's "groups" is what separates it.
    out = {"threshold_logit": op[0], "intercept": b, "benign_val": row(C_va[ben], has_va[ben]),
           "benign_val_top1pct": row(C_va[ben][top], has_va[ben][top]), "classes": {}}
    for lab in np.unique(lab_te):
        m = lab_te == lab
        p = flag_prob(C_te[m].sum(1) + b, op)
        h = has_te[m]
        out["classes"][str(lab)] = {**row(C_te[m], h), "flag@0.01": float(p.mean()),
                                    "flag_with_sentinel": float(p[h].mean()) if h.any() else None,
                                    "flag_without_sentinel": float(p[~h].mean()) if (~h).any() else None}
    if X_va_fix is not None:              # the same model, given repaired features (threshold set on them too)
        zf = contrib(X_va_fix[ben]).sum(1) + b
        op_f, p = operating_point(zf, 0.01), contrib(X_te_fix).sum(1) + b
        p = flag_prob(p, op_f)
        out["on_fixed_inputs"] = {str(lab): float(p[lab_te == lab].mean()) for lab in np.unique(lab_te)}
    top_w = np.argsort(-np.abs(w))[:15]
    out["largest_weights"] = {cols[j]: float(w[j]) for j in top_w}
    out["n_iter"] = int(lr.n_iter_[0])
    return out


def knn_diag(model: KNN, X_te, lab_te, y_tr, tr: Rows, te: Rows, t_tr, t_te, sent_like: np.ndarray, seed: int,
             per_label: int) -> dict:
    """Who the neighbours are, and which columns decide the distance."""
    rng = np.random.default_rng(seed)
    Z_tr, kept = model.m._fit_X, model.kept
    out = {}
    for lab in np.unique(lab_te):
        rows = np.flatnonzero(lab_te == lab)
        rows = rng.choice(rows, min(per_label, len(rows)), replace=False)
        Z = model._z(X_te[rows])
        dist, nn = model.m.kneighbors(Z)
        g = kept[nn]                                          # neighbours as rows of the training set
        d2 = d2_sent = 0.0
        for k in range(nn.shape[1]):
            D = (Z.astype(np.float64) - Z_tr[nn[:, k]]) ** 2
            d2, d2_sent = d2 + D.sum(1), d2_sent + D[:, sent_like].sum(1)
        ok = d2 > 0
        res = {"n": int(len(rows)), "sentinel_share": float(te.has[rows].mean()),
               "attack_neighbours": float((y_tr[g] == 1).mean()),
               "neighbours_with_sentinel": float(tr.has[g].mean()),
               "same_sentinel_pattern": float((tr.flags[g] == te.flags[rows][:, None, :]).all(2).mean()),
               "median_distance": float(np.median(dist)),
               "distance_share_of_sentinel_cols": float((d2_sent[ok] / d2[ok]).mean()) if ok.any() else None}
        if t_tr is not None:
            dt = np.abs(t_tr[g] - t_te[rows][:, None]) / 3600
            res["median_hours_to_neighbours"] = float(np.nanmedian(dt)) if np.isfinite(dt).any() else None
        out[str(lab)] = res
    # Reference: the mix of the searched training rows (what random neighbours would look like)
    out["_training_rows"] = {"n": int(len(kept)), "attack_share": float((y_tr[kept] == 1).mean()),
                             "sentinel_share": float(tr.has[kept].mean()),
                             "sentinel_share_attack": float(tr.has[kept][y_tr[kept] == 1].mean()),
                             "sentinel_share_benign": float(tr.has[kept][y_tr[kept] == 0].mean())}
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("which", choices=list(SETUPS))
    ap.add_argument("--folds", nargs="+", default=None, help="default: all folds of the experiment")
    ap.add_argument("--views", nargs="+", choices=VIEWS, default=None)
    ap.add_argument("--transforms", nargs="+", choices=TRANSFORMS, default=list(TRANSFORMS), help="k-NN only")
    ap.add_argument("--seeds", nargs="+", type=int, default=[0, 1, 2])
    ap.add_argument("--cap-per-label", type=int, default=None)
    ap.add_argument("--leaky", default=None, help="leaky dataset name (default: the paper's)")
    ap.add_argument("--fixed", default=None)
    ap.add_argument("--n-jobs", type=int, default=-1)
    ap.add_argument("--neighbour-sample", type=int, default=2000, help="test flows per label for the k-NN check")
    ap.add_argument("--out", default=str(REPO_ROOT / "results" / "experiments" / "diag_sentinel"))
    a = ap.parse_args()

    S = SETUPS[a.which]
    leaky, fixed = a.leaky or S["leaky"], a.fixed or S["fixed"]
    cap = S["cap"] if a.cap_per_label is None else a.cap_per_label
    tfs = a.transforms if a.which == "knn" else ["default"]
    pair = load_pair(leaky, fixed)
    y_all, lab_all = pair["L"]["is_attack"], pair["L"]["label"]
    split_root = REPO_ROOT / "data" / "splits" / leaky

    for fold in a.folds or S["folds"]:
        (_, fdir), = folds_for(split_root, "random" if fold == "random" else "family", [fold])
        sp = {k: np.load(fdir / f"{k}.npy") for k in ("train", "val", "test")}
        unseen = np.isin(sp["test"], np.load(fdir / "test_unseen.npy")) if fold != "random" else None
        for seed in a.seeds:
            def dst(view, tf):
                return Path(a.out) / a.which / fold / f"{view}{'' if tf == 'default' else '~' + tf}_seed{seed}.json"

            todo = [(v, tf) for v in a.views or S["views"] for tf in tfs if not dst(v, tf).exists()]
            if not todo:
                print(f"{fold} seed{seed}: nothing to do")
                continue
            # Same training rows as run_baselines.py: same generator, same order of calls
            idx = {"train": cap_per_label(sp["train"], lab_all, cap, np.random.default_rng(seed)),
                   "val": sp["val"], "test": sp["test"]}
            t0 = time.time()
            R = {k: Rows(pair, i) for k, i in idx.items()}
            y = {k: y_all[i] for k, i in idx.items()}
            lab_te = lab_all[idx["test"]]
            pool = R["train"].t[R["train"].has]
            if not len(pool):
                sys.exit("no sentinel value in the training rows: wrong leaky copy or capture window?")
            const = float(np.median(pool))
            print(f"{fold} seed{seed}: {len(idx['train']):,} training rows, sentinel in {R['train'].has.mean():.1%}, "
                  f"loaded in {time.time() - t0:.0f}s", flush=True)
            done_view = None
            for view, tf in todo:
                t0 = time.time()
                if view != done_view:
                    made = [make_view(view, R[k], pair["columns"], const, pool, 10 * seed + i)
                            for i, k in enumerate(("train", "val", "test"))]
                    cols, done_view = made[0][1], view
                    base = impute(*(m[0] for m in made))
                X_tr, X_va, X_te = base if tf == "default" else fit_transform(tf, *base, seed=seed)
                model = LogReg(seed) if a.which == "lr" else KNN(seed, n_jobs=a.n_jobs)
                model.fit(X_tr, y["train"])
                s_te = model.score(X_te)
                res = evaluate(s_te, y["test"], unseen, model.score(X_va[y["val"] == 0]), labels=lab_te)
                if a.which == "lr":
                    # medians of this view's training rows, as the model saw them
                    fx = (impute(made[0][0], R["val"].F, R["test"].F)[1:]
                          if view not in ("fixed", "flags", "no-iat") else (None, None))
                    diag = lr_diag(model, X_va, y["val"], X_te, lab_te, R["val"].has, R["test"].has,
                                   cols, *fx)
                else:
                    T = pair["time"]
                    like = np.array([feature_group(c).startswith(("sentinel_cols", "flag_")) for c in cols])
                    diag = knn_diag(model, X_te, lab_te, y["train"], R["train"], R["test"],
                                    None if T is None else T[idx["train"]], None if T is None else T[idx["test"]],
                                    like, seed, a.neighbour_sample)
                res.update({"experiment": a.which, "dataset": leaky, "fold": fold, "view": view, "transform": tf,
                            "seed": seed, "n_train": int(len(X_tr)), "n_features": int(X_tr.shape[1]),
                            "held_out_labels": np.unique(lab_te[y["test"] == 1 if unseen is None else unseen]).tolist(),
                            "benign_labels": np.unique(lab_te[y["test"] == 0]).tolist(),
                            "const": const, "seconds": round(time.time() - t0, 1), "diag": diag})
                p = dst(view, tf)
                p.parent.mkdir(parents=True, exist_ok=True)
                tmp = p.with_suffix(".tmp")
                tmp.write_text(json.dumps(res, indent=1))
                os.replace(tmp, p)
                key = "tpr@0.01" if unseen is None else "tpr_unseen@0.01"
                print(f"{fold} {view} {tf} seed{seed}: {key}={res[key]:.3f} ({res['seconds']:.0f}s)", flush=True)


if __name__ == "__main__":
    main()
