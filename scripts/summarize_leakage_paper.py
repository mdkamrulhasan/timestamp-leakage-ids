"""Tables for the leakage paper from the runs of leakage_runs.sbatch.

python scripts/summarize_leakage_paper.py
Writes results/tables/leakage-paper-<dataset>.md. Values are % at the stated benign FPR (threshold on benign
validation flows), mean ± std over seeds; holdout means average the folds first, then the seeds.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.data.config import REPO_ROOT  # noqa: E402


CLASSICAL = ["logreg", "rf", "xgb", "mlp", "iforest"]


def load(root: Path, **tags) -> pd.DataFrame:
    rows = []
    for p in root.rglob("*.json"):
        r = json.loads(p.read_text())
        r.pop("by_label", None) if not tags.get("keep_by_label") else None
        rows.append(r)
    d = pd.DataFrame(rows)
    for k, v in tags.items():
        if k != "keep_by_label":
            d[k] = v
    return d


def pm(s: pd.Series) -> str:
    return f"{100 * s.mean():.1f} ± {100 * s.std(ddof=0):.1f}" if len(s) else ""


def proto_mean(d: pd.DataFrame, proto: str, metric: str) -> pd.Series:
    """per model: mean over folds per seed, then mean ± std over seeds."""
    x = d[d["protocol"] == proto]
    if x.empty or metric not in x:
        return pd.Series(dtype=object)
    return x.groupby(["model", "seed"])[metric].mean().groupby("model").apply(pm)


def per_fold(d: pd.DataFrame, proto: str, metric: str) -> pd.DataFrame:
    x = d[d["protocol"] == proto]
    if x.empty:
        return pd.DataFrame()
    return x.groupby(["model", "fold"])[metric].apply(pm).unstack("fold")


def md(df) -> str:
    return df.to_markdown() if len(df) else "_(no runs yet)_"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="bccc-cpacket-cloud-ddos-2024")
    a = ap.parse_args()
    ds = a.dataset
    R = REPO_ROOT / "results"
    fixed = load(R / "raw" / ds, data="fixed") if (R / "raw" / ds).exists() else pd.DataFrame()
    lp = R / "leakage_paper"
    extra_fixed = load(lp / "raw" / ds, data="fixed") if (lp / "raw" / ds).exists() else pd.DataFrame()
    leaky = load(lp / "raw" / f"{ds}-leaky", data="leaky") if (lp / "raw" / f"{ds}-leaky").exists() else pd.DataFrame()
    allr = pd.concat([x for x in (fixed, extra_fixed, leaky) if len(x)], ignore_index=True) if any(
        len(x) for x in (fixed, extra_fixed, leaky)) else pd.DataFrame()
    out = [f"# Leakage paper tables: {ds}", "", "% at the stated benign FPR; mean ± std over seeds.", ""]

    # 1. Leak size
    out += ["## 1. Leak size: leaky vs. fixed IAT features", ""]
    if len(allr):
        base = allr[allr["model"].isin(CLASSICAL)]
        rows = {}
        for dname in ("leaky", "fixed"):
            b = base[base["data"] == dname]
            rows[f"{dname}: random TPR@1%"] = proto_mean(b, "random", "tpr@0.01")
            rows[f"{dname}: family TPR_u@1%"] = proto_mean(b, "family", "tpr_unseen@0.01")
            rows[f"{dname}: family TPR_u@0.1%"] = proto_mean(b, "family", "tpr_unseen@0.001")
            rows[f"{dname}: day2 TPR_u@1%"] = proto_mean(b, "extra", "tpr_unseen@0.01")
        t = pd.DataFrame(rows)
        out += [md(t), "", "Per family fold, leaky:", "", md(per_fold(base[base["data"] == "leaky"], "family", "tpr_unseen@0.01")),
                "", "Per family fold, fixed:", "", md(per_fold(base[base["data"] == "fixed"], "family", "tpr_unseen@0.01")), ""]

        # 2. IAT-only ablation
        out += ["## 2. Feature-group ablation (XGBoost): IAT features only / all but IAT", ""]
        ab = allr[allr["model"].str.contains("@cols-iat|@drop-iat") | (allr["model"] == "xgb")]
        rows = {}
        for (dname, model), g in ab.groupby(["data", "model"]):
            key = f"{dname}: {model}"
            rows[key] = {"random TPR@1%": proto_mean(g, "random", "tpr@0.01").get(model, ""),
                         "random AUROC": pm(g[g["protocol"] == "random"]["auroc"]) if (g["protocol"] == "random").any() else "",
                         "family TPR_u@1%": proto_mean(g, "family", "tpr_unseen@0.01").get(model, ""),
                         "n features": int(g["n_features"].iloc[0]) if "n_features" in g else ""}
        out += [md(pd.DataFrame(rows).T), ""]

        # 3. Day-2 holdout
        out += ["## 3. Later-day holdout (train on day-1 attacks, test on the 5 day-2 scenarios)", ""]
        e = allr[allr["protocol"] == "extra"]
        if len(e):
            t = e.groupby(["data", "model"]).agg(**{
                "TPR_u@1%": ("tpr_unseen@0.01", pm), "TPR_u@0.1%": ("tpr_unseen@0.001", pm),
                "known TPR@1%": ("tpr_known@0.01", pm), "AUROC unseen": ("auroc_unseen", pm)})
            out += [md(t), ""]
            ebl = load(lp / "raw" / ds / "extra", keep_by_label=True) if (lp / "raw" / ds / "extra").exists() else pd.DataFrame()
            if len(ebl) and "by_label" in ebl:
                recs = [{"model": r["model"], "seed": r["seed"], "scenario": lab.replace("attack-", ""), "det": v["flag@0.01"]}
                        for _, r in ebl.iterrows() for lab, v in r["by_label"].items() if lab.startswith("attack")]
                bl = pd.DataFrame(recs).groupby(["scenario", "model"])["det"].apply(pm).unstack("model")
                out += ["Per scenario (fixed data, detection at 1% FPR):", "", md(bl), ""]
        else:
            out += ["_(no runs yet)_", ""]

    # 4. Bypass remedies
    out += ["## 4. Remedies for the missed family (family holdout)", ""]
    rr = lp / "remedies" / ds
    if rr.exists():
        r = load(rr)
        t = r.groupby(["model", "fold"])["tpr_unseen@0.01"].apply(pm).unstack("fold")
        t["mean over folds"] = proto_mean(r, "family", "tpr_unseen@0.01")
        t["known TPR@1% (mean)"] = proto_mean(r, "family", "tpr_known@0.01")
        t["test FPR (mean)"] = r.groupby("model")["fpr_test@0.01"].apply(lambda s: f"{100 * s.mean():.2f}")
        out += [md(t), "", "TPR_u at 0.1% FPR:", "", md(r.groupby(["model", "fold"])["tpr_unseen@0.001"].apply(pm).unstack("fold")), ""]
    else:
        out += ["_(no runs yet)_", ""]

    dst = R / "tables" / f"leakage-paper-{ds}.md"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text("\n".join(out))
    print("\n".join(out))
    print(f"Wrote {dst}")


if __name__ == "__main__":
    main()
