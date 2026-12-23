"""Aggregate results/raw JSONs into markdown tables (mean ± std over seeds).

python scripts/summarize_results.py --dataset bccc-cpacket-cloud-ddos-2024
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.data.config import REPO_ROOT  # noqa: E402

METRICS = {"random": ["tpr@0.01", "tpr@0.001", "auroc", "pr_auc", "macro_f1@0.01"],
           "holdout": ["tpr_unseen@0.01", "tpr_unseen@0.001", "auroc_unseen", "tpr_known@0.01", "fpr_test@0.01"]}


def fmt(g: pd.DataFrame, col: str) -> str:
    return f"{g[col].mean():.3f} ± {g[col].std(ddof=0):.3f}"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="bccc-cpacket-cloud-ddos-2024")
    ap.add_argument("--raw", default=None, help="default: results/raw/<dataset>")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    raw = Path(a.raw) if a.raw else REPO_ROOT / "results" / "raw" / a.dataset
    rows = [json.loads(p.read_text()) for p in raw.rglob("*.json")]
    if not rows:
        sys.exit(f"No results under {raw}")
    df = pd.DataFrame(rows)
    out = [f"# Baseline results: {a.dataset}", "",
           "Mean ± std over seeds. Thresholds set on validation benign flows at the stated FPR.", ""]
    for proto in ["random", "family", "scenario"]:
        d = df[df["protocol"] == proto]
        if d.empty:
            continue
        mets = METRICS["random" if proto == "random" else "holdout"]
        out += [f"## {proto}", ""]
        tab = d.groupby(["fold", "model"]).apply(lambda g: pd.Series({m: fmt(g, m) for m in mets}),
                                                 include_groups=False)
        out += [tab.to_markdown(), ""]
        if proto != "random":
            avg = d.groupby(["model", "seed"])[mets].mean().groupby("model").agg(["mean", "std"])
            avg.columns = [f"{m} ({s})" for m, s in avg.columns]
            out += [f"### {proto}: average over held-out groups", "", avg.round(3).to_markdown(), ""]
        cost = d.groupby("model")[["fit_seconds", "score_us_per_flow"]].mean().round(2)
        out += [f"### {proto}: cost", "", cost.to_markdown(), ""]
    dst = Path(a.out) if a.out else REPO_ROOT / "results" / "tables" / f"baselines-{a.dataset}.md"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text("\n".join(out))
    print(f"Wrote {dst}")


if __name__ == "__main__":
    main()
