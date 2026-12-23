"""Leak grid, step 3: leaky-vs-fixed tables and the numbers for the leaky-vs-fixed figure.

python scripts/summarize_leak_grid.py [--fpr 0.01]

Reads results/leak_grid/raw/<name>-grid-{leaky,fixed}/ (scripts/slurm/leak_grid.sbatch). Values are % detected
at the benign FPR (threshold from benign validation flows): `tpr` on the random split, `tpr_unseen` on
holdouts. Family = mean over the family folds per seed, then over seeds (as in the Cloud-DDoS-2024 table).
"Largest-gap fold" = the family fold with the largest |leaky - fixed| gap for the trees (RF, XGBoost, mean of two)
(Cloud-DDoS-2024: Bypass); it is chosen from the results, which the caption must say.

Writes results/tables/leak-grid.md and results/leak_grid/leak-grid.json; copy the JSON to the paper as
figures/data/leak-grid.json and run figures/src/datafigs.py there.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.data.config import REPO_ROOT  # noqa: E402

ROOT = REPO_ROOT / "results" / "leak_grid"
MODELS = ["logreg", "rf", "xgb", "mlp"]
NAMES = {"logreg": "LR", "rf": "RF", "xgb": "XGBoost", "mlp": "MLP"}


def load(dataset: str) -> pd.DataFrame:
    rows = []
    for copy in ("leaky", "fixed"):
        for p in (ROOT / "raw" / f"{dataset}-grid-{copy}").rglob("*.json"):
            r = json.loads(p.read_text())
            r.pop("by_label", None)
            r["copy"] = copy
            rows.append(r)
    return pd.DataFrame(rows)


def cell(d: pd.DataFrame, copy: str, model: str, proto: str, metric: str, fold: str | None = None):
    x = d[(d["copy"] == copy) & (d["model"] == model) & (d["protocol"] == proto)]
    if fold is not None:
        x = x[x["fold"] == fold]
    if x.empty or metric not in x:
        return None
    s = x.groupby("seed")[metric].mean()
    return {"mean": round(100 * float(s.mean()), 1), "std": round(100 * float(s.std(ddof=0)), 1),
            "n_seeds": int(len(s)), "n_folds": int(x["fold"].nunique())}


def summarize(dataset: str, short: str, fpr: str) -> dict | None:
    d = load(dataset)
    if d.empty:
        return None
    tu, tr = f"tpr_unseen@{fpr}", f"tpr@{fpr}"
    out = {"dataset": dataset, "short": short, "fpr": float(fpr), "models": [NAMES[m] for m in MODELS],
           "panels": {}, "per_fold": {}}
    out["panels"]["Random"] = {NAMES[m]: [cell(d, c, m, "random", tr) for c in ("leaky", "fixed")] for m in MODELS}
    out["panels"]["Unseen family"] = {NAMES[m]: [cell(d, c, m, "family", tu) for c in ("leaky", "fixed")]
                                      for m in MODELS}
    folds = sorted(d.loc[d["protocol"] == "family", "fold"].unique())
    gap = {}
    for f in folds:
        out["per_fold"][f] = {NAMES[m]: [cell(d, c, m, "family", tu, f) for c in ("leaky", "fixed")] for m in MODELS}
        g = [v[0]["mean"] - v[1]["mean"] for m, v in out["per_fold"][f].items()
             if m in ("RF", "XGBoost") and v[0] and v[1]]
        if g:
            gap[f] = float(np.mean(g))
    if gap:
        worst = max(gap, key=lambda f: abs(gap[f]))
        out["largest_gap_fold"] = {"fold": worst, "tree_gap_points": round(gap[worst], 1), "all": gap}
        out["panels"][f"Fold: {worst}"] = out["per_fold"][worst]
    out["panels"]["Later capture"] = {NAMES[m]: [cell(d, c, m, "extra", tu, "later") for c in ("leaky", "fixed")]
                                      for m in MODELS}
    prep = ROOT / f"prep-{dataset}.json"
    if prep.exists():
        p = json.loads(prep.read_text())
        out["prep"] = {k: p.get(k) for k in ("n_flows", "n_attack", "n_features", "families", "splits")}
        out["prep"]["later_cut"] = None
        lm = REPO_ROOT / "data" / "splits" / f"{dataset}-grid-leaky" / "extra" / "later" / "meta.json"
        if lm.exists():
            m = json.loads(lm.read_text())
            out["prep"]["later_cut"], out["prep"]["later_labels"] = m.get("cut"), m.get("held_out_labels")
        out["prep"]["flows_leaky"] = p.get("fix_stats", {}).get("flows_with_epoch_in_fixed_cols")
    return out


def fmt(v) -> str:
    return "" if v is None else f"{v['mean']:.1f}"


def table(s: dict) -> str:
    panels = list(s["panels"])
    head = "| Model | " + " | ".join(f"{p} leaky | {p} fixed" for p in panels) + " |"
    lines = [head, "|---|" + "---:|" * (2 * len(panels))]
    for m in s["models"]:
        cells = []
        for p in panels:
            lk, fx = s["panels"][p][m]
            cells += [fmt(lk), fmt(fx)]
        lines.append(f"| {m} | " + " | ".join(cells) + " |")
    pf = ["", "Per family fold (leaky / fixed):", "",
          "| Model | " + " | ".join(s["per_fold"]) + " |", "|---|" + "---:|" * len(s["per_fold"])]
    for m in s["models"]:
        pf.append(f"| {m} | " + " | ".join(f"{fmt(s['per_fold'][f][m][0])} / {fmt(s['per_fold'][f][m][1])}"
                                         for f in s["per_fold"]) + " |")
    return "\n".join(lines + (pf if s["per_fold"] else []))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fpr", default="0.01")
    a = ap.parse_args()
    cfg = yaml.safe_load((REPO_ROOT / "configs" / "leak_grid.yaml").read_text())
    res, md = {}, [f"# Leaky vs. fixed IAT features (TPR % at {float(a.fpr):.1%} benign FPR, mean of seeds)", ""]
    for name, c in cfg["datasets"].items():
        s = summarize(name, c.get("short", name), a.fpr)
        if s is None:
            md += [f"## {name}", "", "_(no runs yet)_", ""]
            continue
        res[name] = s
        md += [f"## {s['short']} ({name})", ""]
        if s.get("prep"):
            md += [f"Flows: {s['prep']['n_flows']:,} ({s['prep']['n_attack']:,} attack); later-capture cut "
                   f"{s['prep'].get('later_cut')}; held out: {s['prep'].get('later_labels')}", ""]
        if s.get("largest_gap_fold"):
            g = s["largest_gap_fold"]
            md += [f"Largest-gap fold: **{g['fold']}** ({g['tree_gap_points']:+.1f} points, trees); "
                   f"all folds: {', '.join(f'{k} {v:+.1f}' for k, v in g['all'].items())}", ""]
        md += [table(s), ""]
    (ROOT).mkdir(parents=True, exist_ok=True)
    (ROOT / "leak-grid.json").write_text(json.dumps(res, indent=1))
    dst = REPO_ROOT / "results" / "tables" / "leak-grid.md"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text("\n".join(md))
    print("\n".join(md))
    print(f"\nWrote {dst} and {ROOT / 'leak-grid.json'}")


if __name__ == "__main__":
    main()
