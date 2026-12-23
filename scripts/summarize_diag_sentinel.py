"""Tables for scripts/diag_sentinel.py -> results/experiments/diag_sentinel/summary.md

  python scripts/summarize_diag_sentinel.py

Starts with a check that the leaky and fixed runs equal the published leak-grid and sweep runs: read nothing else if they differ.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.diag_sentinel import SETUPS  # noqa: E402
from src.data.config import REPO_ROOT  # noqa: E402

TF = ("raw", "slog", "quantile")


def key(d: dict) -> str:
    return "tpr@0.01" if d["fold"] == "random" else "tpr_unseen@0.01"


def ms(v: list, scale: float = 100) -> str:
    v = [x for x in v if x is not None]
    return f"{scale * np.mean(v):.1f} ± {scale * np.std(v):.1f}" if v else "–"


def mean(v: list) -> float:
    v = [x for x in v if x is not None]
    return float(np.mean(v)) if v else float("nan")


def table(head: list[str], rows: list[list]) -> list[str]:
    return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head),
            *("| " + " | ".join(map(str, r)) + " |" for r in rows), ""]


def reference(d: dict) -> float | None:
    """The published run this one repeats."""
    ds = SETUPS[d["experiment"]][d["view"]]
    proto = Path("random/all") if d["fold"] == "random" else Path("family") / d["fold"]
    if d["experiment"] == "lr":
        p = REPO_ROOT / "results/leak_grid/raw" / ds / proto / f"logreg_seed{d['seed']}.json"
    else:
        p = REPO_ROOT / "results/experiments/sweep/raw" / ds / proto / f"knn~{d['transform']}_seed{d['seed']}.json"
    return json.loads(p.read_text())[key(d)] if p.exists() else None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(REPO_ROOT / "results" / "experiments" / "diag_sentinel"))
    a = ap.parse_args()
    root = Path(a.root)
    runs = [json.loads(p.read_text()) for p in sorted(root.glob("*/*/*_seed*.json"))]
    if not runs:
        sys.exit(f"no runs in {root}")

    def sel(exp, **kw):
        return [d for d in runs if d["experiment"] == exp and all(d[k] == v for k, v in kw.items())]

    out = ["# Diagnostics for the two unexplained results", "",
           "Values are detection rates (%) at 1% benign FPR, mean ± SD over seeds, unless stated. "
           "Views and columns are explained in scripts/diag_sentinel.py and REPRODUCE.md.", ""]
    diffs = [(abs(d[key(d)] - r), d) for d in runs if d["view"] in ("leaky", "fixed")
             and (r := reference(d)) is not None]
    out += ["## Check against the published runs", ""]
    if diffs:
        worst, d = max(diffs, key=lambda x: x[0])
        out += [f"{len(diffs)} repeated runs; largest difference {100 * worst:.2f} points "
                f"({d['experiment']} {d['fold']} {d['view']} {d['transform']} seed {d['seed']}). "
                + ("OK." if worst < 0.005 else "**DIFFERS: find out why before using the tables below.**"), ""]
    else:
        out += ["No published run found to compare with.", ""]

    lr = SETUPS["lr"]
    folds = sorted({d["fold"] for d in sel("lr")})
    if folds:
        out += ["## Logistic regression, held-out family", ""]
        out += table(["view", *folds], [[v, *(ms([d[key(d)] for d in sel("lr", fold=f, view=v)]) for f in folds)]
                                        for v in lr["views"]])
    for f in folds:
        held = sel("lr", fold=f)[0]["held_out_labels"]
        out += [f"### {f}: where the logit comes from", "",
                "Mean contribution of each feature group, relative to the mean benign validation flow. The threshold "
                "is set by the row 'benign, top 1%'. A class is detected when its total reaches the threshold.", ""]
        for v in lr["views"]:
            ds = [d["diag"] for d in sel("lr", fold=f, view=v)]
            if not ds:
                continue
            gs = list(ds[0]["benign_val"]["groups"])

            def line(name, get, flag=None):
                return [name, f"{100 * mean([get(d)['sentinel_share'] for d in ds]):.0f}",
                        *(f"{mean([get(d)['groups'][g] - d['benign_val']['groups'][g] for d in ds]):+.2f}" for g in gs),
                        f"{mean([get(d)['logit'] - d['benign_val']['logit'] for d in ds]):+.2f}", flag or ""]

            rows = [line("benign, top 1%", lambda d: d["benign_val_top1pct"])]
            for lab in sorted(ds[0]["classes"], key=lambda c: (c not in held, c)):
                if ds[0]["classes"][lab]["n"] >= 100:
                    name = lab + (" (held out)" if lab in held else "")
                    rows.append(line(name, lambda d, c=lab: d["classes"][c],
                                     ms([d["classes"][lab]["flag@0.01"] for d in ds])))
            thr = mean([d["threshold_logit"] - d["benign_val"]["logit"] for d in ds])
            out += [f"**{v}** (threshold {thr:+.2f})", ""]
            out += table(["flows", "sentinel %", *gs, "total", "flagged %"], rows)
            if "on_fixed_inputs" in ds[0]:
                out += ["Same model given repaired features: " + "; ".join(
                    f"{h} {ms([d['on_fixed_inputs'][h] for d in ds])} flagged" for h in held) + ".", ""]

    kn = SETUPS["knn"]
    folds = sorted({d["fold"] for d in sel("knn")}, key=lambda f: (f == "random", f))
    if folds:
        out += ["## k-NN on Cloud-DDoS-2024", ""]
        out += table(["view", "input", *folds],
                     [[v, tf, *(ms([d[key(d)] for d in sel("knn", fold=f, view=v, transform=tf)]) for f in folds)]
                      for tf in TF for v in kn["views"] if sel("knn", view=v, transform=tf)])
        out += ["### Neighbours of the test flows", "",
                "Held-out attack flows (for `random`: all attacks) and benign flows, labels weighted by their number "
                "of test flows. 'Sentinel share of distance' is the part of the squared distance due to the sentinel "
                "columns.", ""]
        rows = []
        for f in folds:
            for tf in TF:
                for v in kn["views"]:
                    ds = sel("knn", fold=f, view=v, transform=tf)
                    for who in ("held-out", "benign") if ds else ():
                        def agg(k):
                            vals = []
                            for d in ds:
                                labs = [c for c in d["diag"] if c in d["by_label"] and picks(d, c, who)
                                        and d["diag"][c].get(k) is not None]
                                w = [d["by_label"][c]["n"] for c in labs]
                                vals.append(np.average([d["diag"][c][k] for c in labs], weights=w) if labs else None)
                            return mean(vals)
                        rows.append([f, tf, v, who, f"{100 * agg('sentinel_share'):.0f}",
                                     f"{100 * agg('attack_neighbours'):.0f}",
                                     f"{100 * agg('same_sentinel_pattern'):.0f}",
                                     f"{100 * agg('distance_share_of_sentinel_cols'):.0f}",
                                     f"{agg('median_hours_to_neighbours'):.1f}"])
        out += table(["fold", "input", "view", "flows", "sentinel %", "attack neighbours %", "same pattern %",
                      "sentinel share of distance %", "median h to neighbours"], rows)
    (root / "summary.md").write_text("\n".join(out))
    print("\n".join(out[:14]))
    print(f"wrote {root / 'summary.md'} ({len(runs)} runs)")


def picks(d: dict, label: str, who: str) -> bool:
    if who == "benign":
        return label in d["benign_labels"]
    return label in d["held_out_labels"]


if __name__ == "__main__":
    main()
