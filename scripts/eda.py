"""First-pass EDA and leakage sanity checks. Writes a markdown report.

python scripts/eda.py --config configs/data/cloud_ddos_2024.yaml [--data-dir ...] [--nrows 50000]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.data.config import REPO_ROOT, load_config  # noqa: E402
from src.data.leakage import leakage_columns  # noqa: E402
from src.data.load import numeric_features, read_flows  # noqa: E402


def single_feature_auc(X: pd.DataFrame, y: np.ndarray, top: int = 15) -> pd.Series:
    """AUC of each raw feature alone for attack-vs-benign (max of AUC, 1-AUC).
    Many features near 1.0 suggests the task is trivially separable (design smell)."""
    y = np.asarray(y).astype(bool)
    n1, n0 = int(y.sum()), int((~y).sum())
    if n1 == 0 or n0 == 0:
        return pd.Series(dtype=float)
    # Mann-Whitney U form of ROC-AUC (no sklearn needed, ties get average rank)
    ranks = X.rank(method="average")
    auc = (ranks[y].sum() - n1 * (n1 + 1) / 2) / (n1 * n0)
    return np.maximum(auc, 1 - auc).sort_values(ascending=False).head(top)


def per_class_table(df: pd.DataFrame, X: pd.DataFrame, max_benign: int = 20_000) -> str:
    rng = np.random.default_rng(0)
    benign = df["is_attack"].values == 0
    if benign.sum() > max_benign:  # cap benign rows so ranking stays fast on small machines
        keep = rng.choice(np.flatnonzero(benign), max_benign, replace=False)
        benign = np.zeros(len(df), dtype=bool)
        benign[keep] = True
    rows = []
    for lab in sorted(df.loc[df["is_attack"] == 1, "label"].unique()):
        m = benign | (df["label"].values == lab)
        s = single_feature_auc(X[m], (df["label"].values[m] == lab).astype(int), top=5)
        rows.append({"class": lab, "n": int((df["label"] == lab).sum()),
                     "best_auc": round(float(s.iloc[0]), 4),
                     "top_features": ", ".join(f"{k} ({v:.3f})" for k, v in s.items())})
    return pd.DataFrame(rows).to_markdown(index=False)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--data-dir")
    ap.add_argument("--nrows", type=int, default=None)
    ap.add_argument("--sample-frac", type=float, default=None, help="row sample for low-RAM machines")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()

    cfg = load_config(a.config, a.data_dir)
    df = read_flows(cfg, nrows=a.nrows, sample_frac=a.sample_frac, seed=cfg["split"]["seed"])
    leak = leakage_columns(df.columns, cfg.get("leakage_patterns", []))
    meta = ["label", "coarse_label", "is_attack", "source_file"]
    X = numeric_features(df, exclude=leak + meta)
    y = df["is_attack"].values
    rng = np.random.default_rng(0)
    sub = np.sort(rng.choice(len(df), min(len(df), 100_000), replace=False))  # random, not file order

    lines = [f"# EDA: {cfg['name']}", "",
             f"- Rows: {len(df):,} (nrows per file: {a.nrows}, sample frac: {a.sample_frac})",
             f"- Files: {df['source_file'].nunique()}",
             f"- Columns: {df.shape[1]} total, {X.shape[1]} numeric features after leakage/constant removal",
             f"- Attack share: {y.mean():.3f}", "",
             "## Leakage-prone columns dropped", "", ", ".join(leak) or "(none matched)", "",
             "## Non-numeric columns", "",
             ", ".join(c for c in df.columns if df[c].dtype == object and c not in meta) or "(none)", "",
             "## Class counts", "", df["label"].value_counts().to_frame("count").to_markdown(), "",
             "## Per-class: top 5 single-feature AUC vs benign (detects trivially separable classes)", "",
             per_class_table(df, X), "",
             "## Rows per file and label", "",
             pd.crosstab(df["source_file"], df["label"]).to_markdown(), "",
             "## Top single-feature AUC (attack vs benign)", "",
             single_feature_auc(X.iloc[sub], y[sub]).to_frame("auc").to_markdown(), ""]
    out = Path(a.out) if a.out else REPO_ROOT / "docs" / f"eda-{cfg['name']}.md"
    out.write_text("\n".join(lines))
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
