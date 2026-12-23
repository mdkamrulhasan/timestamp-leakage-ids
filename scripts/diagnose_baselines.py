"""Diagnostics for baseline (or any detector's) results. Writes one markdown report.

python scripts/diagnose_baselines.py --dataset bccc-cpacket-cloud-ddos-2024

Needs: scripts/make_splits.py (splits + feature cache) and scripts/run_baselines.py with score
saving (results/raw/<dataset>/ and results/scores/<dataset>/).

Sections:
  1. Seed instability: runs whose detection rate changes by more than 0.1 between seeds.
  2. Bootstrap 95% CIs of the detection rate and paired differences against a reference model.
  3. Detection per scenario inside each family fold, next to that scenario's own holdout result,
     plus the false-positive rate per benign activity.
  4. Single-feature separability per holdout fold (shortcut check): can one feature alone
     separate the held-out attack from benign, and did training data point the same way?
  5. Deep dive into folds where tree models and linear/MLP models disagree by more than 0.5
     (e.g. BYPass-V1): a depth-3 tree's rules, and where the held-out flows fall relative to the
     training ranges of the top features (are trees extrapolating?).
  6. Score distributions (IsolationForest and the reference model): why anomaly scores miss attacks.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from functools import lru_cache
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import rankdata
from sklearn.tree import DecisionTreeClassifier, export_text

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.data.config import REPO_ROOT  # noqa: E402
from src.data.features import load_feature_cache  # noqa: E402
from src.eval.metrics import flag_prob, operating_point  # noqa: E402
from src.eval.stats import bootstrap_tpr, ci  # noqa: E402

TREES, OTHERS = ("rf", "xgb"), ("logreg", "mlp")
HOLDOUTS = ("family", "scenario")
SECTIONS = ("seeds", "bootstrap", "per_scenario", "single_feature", "deep_dive", "distributions")


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def md(df: pd.DataFrame, **kw) -> str:
    return df.astype(object).where(df.notna(), "").to_markdown(**kw) if len(df) else "_(nothing to report)_"


class Ctx:
    """Feature cache, split files, results and scores for one dataset."""

    def __init__(self, dataset: str, fpr: float):
        self.fpr, self.tag = fpr, f"{fpr:g}"
        self.cache = load_feature_cache(REPO_ROOT / "data" / "processed" / dataset)
        self.X, self.y, self.lab = self.cache["X"], self.cache["is_attack"], self.cache["label"]
        self.cols = np.array(self.cache["columns"])
        self.split_root = REPO_ROOT / "data" / "splits" / dataset
        raw = REPO_ROOT / "results" / "raw" / dataset
        rows = [json.loads(p.read_text()) for p in raw.rglob("*.json")]
        self.res = pd.DataFrame(rows).drop(columns=["by_label"], errors="ignore")
        self.score_files = {}
        self.skipped: list[Path] = []
        for p in sorted((REPO_ROOT / "results" / "scores" / dataset).rglob("*.npz")):
            proto, fold = p.parent.parent.name, p.parent.name
            model = p.stem.rsplit("_seed", 1)[0]
            self.score_files.setdefault((proto, fold, model), []).append(p)

    def primary(self, proto: str) -> str:
        return f"tpr@{self.tag}" if proto == "random" else f"tpr_unseen@{self.tag}"

    @lru_cache(maxsize=64)
    def split(self, proto: str, fold: str) -> dict:
        d = self.split_root / "random" if proto == "random" else self.split_root / proto / fold
        sp = {k: np.load(d / f"{k}.npy") for k in ("train", "val", "test")}
        sp["unseen"] = (np.isin(sp["test"], np.load(d / "test_unseen.npy")) if proto != "random"
                        else np.zeros(len(sp["test"]), bool))
        return sp

    def scores(self, proto: str, fold: str, model: str) -> list[dict]:
        out = []
        test_idx = self.split(proto, fold)["test"]
        for p in self.score_files.get((proto, fold, model), []):
            z = np.load(p)
            if not np.array_equal(z["test_idx"], test_idx):
                # e.g. prompting runs, scored on a sample of the test flows, or runs from older splits:
                # leave them out of the score-based sections instead of stopping the whole report
                if p not in self.skipped:
                    self.skipped.append(p)
                    log(f"skip {p.relative_to(REPO_ROOT)}: test indices differ from the current split")
                continue
            out.append({"test": z["test"], "val_benign": z["val_benign"]})
        return out

    def folds(self, proto: str) -> list[str]:
        return sorted(self.res.loc[self.res["protocol"] == proto, "fold"].unique())

    def models(self) -> list[str]:
        order = ["logreg", "rf", "xgb", "mlp", "iforest"]
        found = list(self.res["model"].unique())
        return [m for m in order if m in found] + sorted(m for m in found if m not in order)


# ----------------------------------------------------------------------------- 1. seeds
def sec_seeds(c: Ctx) -> list[str]:
    rows = []
    for (proto, fold, model), g in c.res.groupby(["protocol", "fold", "model"]):
        g = g.sort_values("seed")
        pre = "tpr" if proto == "random" else "tpr_unseen"
        for m in (f"{pre}@0.01", f"{pre}@0.001"):
            v = g[m].to_numpy()
            if len(v) > 1 and v.max() - v.min() > 0.1:
                rows.append({"protocol": proto, "fold": fold, "model": model, "metric": m,
                             "per seed": ", ".join(f"s{s}={x:.3f}" for s, x in zip(g["seed"], v))})
    return ["## 1. Seed instability", "",
            "Runs whose detection rate differs by more than 0.1 between training seeds. "
            "Splits are fixed, so this is model variance only.", "", md(pd.DataFrame(rows), index=False), ""]


# ----------------------------------------------------------------------------- 2. bootstrap
def sec_bootstrap(c: Ctx, ref: str, n_boot: int) -> list[str]:
    out = ["## 2. Bootstrap confidence intervals", "",
           f"Detection rate at FPR {c.tag} with 95% bootstrap CIs ({n_boot} replicates). Each replicate "
           "resamples the scored attack flows and the benign validation flows that set the threshold, "
           "and averages over training seeds. Δ is the paired difference against "
           f"`{ref}` (same replicates); `*` marks a CI that excludes 0. Averages over held-out groups "
           "reflect sampling within folds only, not the choice of folds.", ""]
    fmt = lambda p, r: f"{p:.3f} [{ci(r)[0]:.3f}, {ci(r)[1]:.3f}]"  # noqa: E731

    def fmt_d(r):
        lo, hi = ci(r)
        return f"{r.mean():+.3f} [{lo:+.3f}, {hi:+.3f}]" + (" *" if lo > 0 or hi < 0 else "")

    for proto in ["random", *HOLDOUTS]:
        folds = c.folds(proto)
        if not folds:
            continue
        rows, per_model = [], {}
        for fold in folds:
            sp = c.split(proto, fold)
            pos = sp["unseen"] if proto != "random" else c.y[sp["test"]] == 1
            if not pos.any():
                continue
            reps = {}
            for model in c.models():
                sc = c.scores(proto, fold, model)
                if not sc:
                    continue
                p, r = bootstrap_tpr([s["test"][pos] for s in sc], [s["val_benign"] for s in sc],
                                     c.fpr, n_boot)
                reps[model] = (p, r)
                per_model.setdefault(model, []).append((p, r))
            for model, (p, r) in reps.items():
                row = {"fold": fold, "model": model, f"TPR@{c.tag} [95% CI]": fmt(p, r)}
                if ref in reps and model != ref:
                    row[f"Δ vs {ref}"] = fmt_d(r - reps[ref][1])
                rows.append(row)
        log(f"bootstrap {proto}: {len(folds)} folds")
        out += [f"### {proto}", "", md(pd.DataFrame(rows), index=False), ""]
        if proto != "random" and per_model:
            avg = []
            ref_r = np.mean([r for _, r in per_model[ref]], axis=0) if ref in per_model else None
            for model, lst in per_model.items():
                if len(lst) != len(folds):
                    continue
                p, r = np.mean([x for x, _ in lst]), np.mean([x for _, x in lst], axis=0)
                row = {"model": model, f"mean TPR@{c.tag} [95% CI]": fmt(p, r)}
                if ref_r is not None and model != ref:
                    row[f"Δ vs {ref}"] = fmt_d(r - ref_r)
                avg.append(row)
            out += [f"### {proto}: average over held-out groups", "", md(pd.DataFrame(avg), index=False), ""]
    return out


# ----------------------------------------------------------------------------- 3. per scenario
def flag_rate(c: Ctx, sc: list[dict], mask: np.ndarray) -> float:
    return float(np.mean([flag_prob(s["test"][mask], operating_point(s["val_benign"], c.fpr)).mean() for s in sc]))


def sec_per_scenario(c: Ctx) -> list[str]:
    out = ["## 3. Detection per scenario", "",
           f"Inside each family fold, the detection rate (TPR@{c.tag}, mean over seeds) of each held-out "
           "scenario. `fam / scen` puts it next to the same scenario's own scenario-holdout result, where "
           "its siblings stay in training. A pooled family number hides small scenarios.", ""]
    rows = []
    for fold in c.folds("family"):
        sp = c.split("family", fold)
        labs = c.lab[sp["test"]]
        for scen in sorted(np.unique(labs[sp["unseen"]])):
            m = sp["unseen"] & (labs == scen)
            row = {"family": fold, "scenario": scen, "n": int(m.sum())}
            for model in c.models():
                sc = c.scores("family", fold, model)
                if not sc:
                    continue
                own = c.res[(c.res["protocol"] == "scenario") & (c.res["fold"] == scen) & (c.res["model"] == model)]
                own_s = f"{own[c.primary('scenario')].mean():.3f}" if len(own) else "–"
                row[model] = f"{flag_rate(c, sc, m):.3f} / {own_s}"
            rows.append(row)
    out += [md(pd.DataFrame(rows), index=False), ""]

    if c.folds("random"):
        sp = c.split("random", "all")
        labs, ben = c.lab[sp["test"]], c.y[sp["test"]] == 0
        rows = []
        for act in sorted(np.unique(labs[ben])):
            m = ben & (labs == act)
            row = {"benign activity": act, "n": int(m.sum())}
            for model in c.models():
                sc = c.scores("random", "all", model)
                if sc:
                    row[model] = f"{flag_rate(c, sc, m):.4f}"
            rows.append(row)
        out += [f"### False-positive rate per benign activity (random split, threshold at FPR {c.tag})", "",
                md(pd.DataFrame(rows), index=False), ""]
    return out


# ----------------------------------------------------------------------------- 4. single feature
def col_auc(P: np.ndarray, N: np.ndarray) -> np.ndarray:
    """Per-column AUROC of P (positives) vs N. > 0.5 means positives have larger values.
    NaN is treated as its own value, below every observed one."""
    A = np.vstack([P, N]).astype(np.float64)
    nan = np.isnan(A)
    if nan.any():
        lo = np.where(nan.all(0), 0.0, np.nanmin(np.where(nan, np.inf, A), axis=0))
        A = np.where(nan, lo - 1.0, A)
    R = rankdata(A, axis=0)
    n1, n0 = len(P), len(N)
    return (R[:n1].sum(0) - n1 * (n1 + 1) / 2) / (n1 * n0)


def rows_of(c: Ctx, idx: np.ndarray, n: int, rng) -> np.ndarray:
    if len(idx) > n:
        idx = rng.choice(idx, n, replace=False)
    return np.asarray(c.X[np.sort(idx)], dtype=np.float32)


def sec_single_feature(c: Ctx, sample: int) -> tuple[list[str], dict]:
    out = ["## 4. Single-feature separability (shortcut check)", "",
           "For each holdout fold, the AUROC of every feature *on its own* for held-out attack flows vs. "
           "test benign flows (`AUC unseen`), and for known attack vs. benign flows in training "
           "(`AUC train`, same feature). 0.5 = no signal, > 0.5 = attacks have larger values. One feature "
           "near 0 or 1 is a shortcut candidate. If `AUC train` points the same way, a model can learn "
           f"that direction from other attacks. Up to {sample:,} flows per group.", ""]
    rows, top = [], {}
    rng = np.random.default_rng(0)
    for proto in HOLDOUTS:
        for fold in c.folds(proto):
            sp = c.split(proto, fold)
            te, tr = sp["test"], sp["train"]
            U = rows_of(c, te[sp["unseen"]], sample, rng)
            B = rows_of(c, te[c.y[te] == 0], sample, rng)
            KA = rows_of(c, tr[c.y[tr] == 1], sample, rng)
            KB = rows_of(c, tr[c.y[tr] == 0], sample, rng)
            au, at = col_auc(U, B), col_auc(KA, KB)
            strength = np.abs(au - 0.5)
            order = np.argsort(-strength)
            top[(proto, fold)] = [(int(j), float(au[j]), float(at[j])) for j in order[:5]]
            j = order[0]
            rows.append({"protocol": proto, "fold": fold,
                         "features with AUC ≥ 0.95 or ≤ 0.05": int((strength >= 0.45).sum()),
                         "best feature": c.cols[j], "AUC unseen": round(float(au[j]), 3),
                         "AUC train": round(float(at[j]), 3),
                         "same direction": "yes" if (au[j] - 0.5) * (at[j] - 0.5) > 0 else "NO"})
        log(f"single-feature {proto}: done")
    out += [md(pd.DataFrame(rows), index=False), ""]
    return out, top


# ----------------------------------------------------------------------------- 5. deep dive
def disagreeing_folds(c: Ctx, gap: float) -> list[tuple[str, str]]:
    out = []
    for proto in HOLDOUTS:
        d = c.res[c.res["protocol"] == proto].groupby(["fold", "model"])[c.primary(proto)].mean().unstack()
        t = [m for m in TREES if m in d]
        o = [m for m in OTHERS if m in d]
        if t and o:
            out += [(proto, f) for f in d.index[(d[t].max(axis=1) - d[o].max(axis=1)) >= gap]]
    return out


def pct(a: np.ndarray, q) -> list[float]:
    a = a[~np.isnan(a)]
    return list(np.percentile(a, q)) if len(a) else [np.nan] * len(np.atleast_1d(q))


def sec_deep_dive(c: Ctx, folds: list[tuple[str, str]], top: dict, sample: int) -> list[str]:
    out = ["## 5. Deep dive: folds where trees and linear/MLP models disagree", "",
           "For each fold: (a) a depth-3 decision tree trained on the fold's training data (benign vs. "
           "known attacks), its rules and what it detects; (b) for the 5 strongest single features, "
           "where the held-out flows sit relative to training. `% unseen outside known-attack range` "
           "counts held-out flows below the 0.1th or above the 99.9th percentile of known-attack "
           "training flows: high values mean the model must extrapolate. Trees extrapolate as a "
           "constant past their last split, linear models and MLPs keep the learned slope.", ""]
    if not folds:
        return out + ["_(no fold meets the disagreement criterion)_", ""]
    rng = np.random.default_rng(0)
    for proto, fold in folds:
        sp = c.split(proto, fold)
        tr, te = sp["train"], sp["test"]
        sub = np.sort(rng.choice(tr, min(len(tr), 4 * sample), replace=False))
        Xtr, ytr = np.asarray(c.X[sub], np.float32), c.y[sub]
        med = np.nan_to_num(np.nanmedian(Xtr, axis=0))
        fill = lambda A: np.where(np.isnan(A), med, A)  # noqa: E731
        dt = DecisionTreeClassifier(max_depth=3, class_weight="balanced", random_state=0).fit(fill(Xtr), ytr)
        Xte = fill(np.asarray(c.X[te], np.float32))
        pred = dt.predict(Xte).astype(bool)
        ben = c.y[te] == 0
        out += [f"### {proto} / {fold}", "",
                f"(a) Depth-3 tree: held-out detection {pred[sp['unseen']].mean():.3f}, "
                f"benign FPR {pred[ben].mean():.4f}, known-attack detection "
                f"{pred[(c.y[te] == 1) & ~sp['unseen']].mean():.3f}.", "",
                "```", export_text(dt, feature_names=list(c.cols), decimals=3).rstrip(), "```", ""]
        if (proto, fold) not in top:
            continue
        feats = [j for j, _, _ in top[(proto, fold)]]
        U = np.asarray(c.X[te[sp["unseen"]]][:, feats], np.float64)
        KA = np.asarray(c.X[np.sort(tr[c.y[tr] == 1])][:, feats], np.float64)
        KB = np.asarray(c.X[np.sort(rng.choice(tr[c.y[tr] == 0], min(4 * sample, int((c.y[tr] == 0).sum())),
                                               replace=False))][:, feats], np.float64)
        rows = []
        for k, (j, au, at) in enumerate(top[(proto, fold)]):
            lo, hi = pct(KA[:, k], [0.1, 99.9])
            u = U[~np.isnan(U[:, k]), k]
            b99 = pct(KB[:, k], [1, 99])
            beyond = (u > b99[1]).mean() if au > 0.5 else (u < b99[0]).mean()
            rows.append({"feature": c.cols[j], "AUC unseen": round(au, 3), "AUC train": round(at, 3),
                         "benign p1 / p50 / p99": " / ".join(f"{x:.4g}" for x in pct(KB[:, k], [1, 50, 99])),
                         "known attack p1 / p50 / p99": " / ".join(f"{x:.4g}" for x in pct(KA[:, k], [1, 50, 99])),
                         "unseen p1 / p50 / p99": " / ".join(f"{x:.4g}" for x in pct(U[:, k], [1, 50, 99])),
                         "% unseen outside known-attack range": f"{100 * ((u < lo) | (u > hi)).mean():.1f}",
                         "% unseen beyond benign p1/p99 (attack side)": f"{100 * beyond:.1f}"})
        out += ["(b) Top single features:", "", md(pd.DataFrame(rows), index=False), ""]
        log(f"deep dive {proto}/{fold}: done")
    return out


# ----------------------------------------------------------------------------- 6. distributions
def sec_distributions(c: Ctx, ref: str) -> list[str]:
    out = ["## 6. Score distributions", "",
           "Seed-0 scores by group. `% flagged` is the share flagged at the operating point that "
           f"gives FPR {c.tag} (the detection threshold); `% > benign p50` is the share above the median "
           "benign score. An anomaly detector with decent AUROC but near-zero detection has attacks "
           "that are unusual on average but less unusual than the benign tail.", ""]
    rows = []
    for proto in ["random", "family"]:
        for fold in c.folds(proto):
            sp = c.split(proto, fold)
            yt = c.y[sp["test"]]
            groups = {"test benign": yt == 0, "known attack": (yt == 1) & ~sp["unseen"]}
            if proto != "random":
                groups["unseen attack"] = sp["unseen"]
            for model in [m for m in ("iforest", ref) if m in c.models()]:
                sc = c.scores(proto, fold, model)
                if not sc:
                    continue
                s, v = sc[0]["test"], sc[0]["val_benign"]
                op, med = operating_point(v, c.fpr), np.median(v)
                for g, m in {"val benign": None, **groups}.items():
                    x = v if m is None else s[m]
                    if not len(x):
                        continue
                    q = np.percentile(x, [1, 50, 90, 99])
                    rows.append({"fold": f"{proto}/{fold}", "model": model, "group": g, "n": len(x),
                                 "p1 / p50 / p90 / p99": " / ".join(f"{y:.4g}" for y in q),
                                 "% flagged": f"{100 * flag_prob(x, op).mean():.1f}",
                                 "% > benign p50": f"{100 * (x > med).mean():.1f}"})
    return out + [md(pd.DataFrame(rows), index=False), ""]


# ----------------------------------------------------------------------------- main
def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="bccc-cpacket-cloud-ddos-2024")
    ap.add_argument("--fpr", type=float, default=0.01)
    ap.add_argument("--ref", default="xgb", help="reference model for paired differences")
    ap.add_argument("--n-boot", type=int, default=1000)
    ap.add_argument("--sample", type=int, default=50_000, help="flows per group for feature checks")
    ap.add_argument("--gap", type=float, default=0.5, help="tree vs. linear/MLP gap that triggers a deep dive")
    ap.add_argument("--deep-dive", nargs="*", default=[], metavar="PROTOCOL/FOLD",
                    help="extra folds to deep-dive, e.g. scenario/attack-tcp-flag-osyn")
    ap.add_argument("--sections", nargs="+", default=list(SECTIONS), choices=SECTIONS)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()

    c = Ctx(a.dataset, a.fpr)
    if c.res.empty:
        sys.exit("No results found: run scripts/run_baselines.py first")
    if not c.score_files and set(a.sections) & {"bootstrap", "per_scenario", "distributions"}:
        sys.exit("No saved scores under results/scores/: rerun scripts/run_baselines.py (it now saves them)")
    log(f"{len(c.res)} result files, {sum(map(len, c.score_files.values()))} score files")

    out = [f"# Baseline diagnostics: {a.dataset}", "",
           f"Generated {time.strftime('%Y-%m-%d %H:%M')} by `scripts/diagnose_baselines.py`. "
           f"Detection threshold: FPR {a.fpr:g} on benign validation flows.", ""]
    top: dict = {}
    if "seeds" in a.sections:
        out += sec_seeds(c)
    if "bootstrap" in a.sections:
        out += sec_bootstrap(c, a.ref, a.n_boot)
    if "per_scenario" in a.sections:
        out += sec_per_scenario(c)
    if "single_feature" in a.sections or "deep_dive" in a.sections:
        lines, top = sec_single_feature(c, a.sample)
        if "single_feature" in a.sections:
            out += lines
    if "deep_dive" in a.sections:
        folds = disagreeing_folds(c, a.gap) + [tuple(f.split("/", 1)) for f in a.deep_dive]
        out += sec_deep_dive(c, list(dict.fromkeys(folds)), top, a.sample)
    if "distributions" in a.sections:
        out += sec_distributions(c, a.ref)

    if c.skipped:
        out += ["## Score files left out", "",
                "Their test indices differ from the current split files (prompting runs score a sample of the "
                "test flows; others predate the current splits). Their JSON results are unaffected.", ""]
        out += [f"- `{p.relative_to(REPO_ROOT)}`" for p in c.skipped] + [""]
    dst = Path(a.out) if a.out else REPO_ROOT / "results" / "tables" / f"diagnostics-{a.dataset}.md"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text("\n".join(out))
    log(f"Wrote {dst}")


if __name__ == "__main__":
    main()
