"""Why does k-NN not gain on Bypass with quantile inputs? Read from the scores that sweep already saved (no training).

  python scripts/diag_knn_scores.py            # finds results/experiments/sweep/scores here or under $LZD_STORE

For each data copy and input transform on the held-out Bypass fold:
  - detection at several benign false-positive rates (thresholds from benign validation flows, as in every result);
  - where the scores of the held-out flows sit relative to the 1% threshold;
  - which benign validation flows set that threshold: how many were captured within 5 minutes of a training attack.
Writes results/experiments/diag_sentinel/knn-scores.md and .json (aggregates only).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.data.config import REPO_ROOT  # noqa: E402
from src.eval.metrics import flag_prob, operating_point  # noqa: E402

DS = "bccc-cpacket-cloud-ddos-2024"
FPRS = (0.001, 0.005, 0.01, 0.015, 0.02, 0.03, 0.05, 0.1)
QUANTILES = (5, 25, 50, 75, 95)


def gap_to_nearest(t: np.ndarray, ref: np.ndarray) -> np.ndarray:
    """Distance from each t to the nearest value in ref (NaN stays NaN)."""
    ref = np.sort(ref[np.isfinite(ref)])
    i = np.clip(np.searchsorted(ref, t), 1, len(ref) - 1)
    out = np.minimum(np.abs(t - ref[i - 1]), np.abs(t - ref[i]))
    return np.where(np.isfinite(t), out, np.nan)


def share_near(gap: np.ndarray, seconds: float) -> float | None:
    gap = gap[np.isfinite(gap)]
    return float((gap <= seconds).mean()) if len(gap) else None


def one_run(npz: Path, split: Path, y: np.ndarray, t: np.ndarray | None, near_s: float) -> dict:
    z = np.load(npz)
    va, te = z["val_benign"], z["test"]
    val_rows = np.load(split / "val.npy")
    val_rows = val_rows[y[val_rows] == 0]
    if len(val_rows) != len(va) or not np.array_equal(np.load(split / "test.npy"), z["test_idx"]):
        sys.exit(f"{npz} does not belong to the splits in {split}")
    held = te[np.isin(z["test_idx"], np.load(split / "test_unseen.npy"))]
    op = operating_point(va, 0.01)
    top = va >= op[0]
    out = {"tpr": {f"{f:g}": float(flag_prob(held, operating_point(va, f)).mean()) for f in FPRS},
           "threshold": op[0], "benign_at_or_above": int(top.sum()),
           "held_out_score_quantiles": np.percentile(held, QUANTILES).tolist(),
           # the false-positive rate one would have to accept to detect half / 90% of the held-out flows
           "fpr_for_half": float((va >= np.percentile(held, 50)).mean()),
           "fpr_for_90": float((va >= np.percentile(held, 10)).mean())}
    if t is not None:
        tr = np.load(split / "train.npy")
        gap = gap_to_nearest(t[val_rows], t[tr[y[tr] == 1]])
        out |= {"near_attack_all_benign": share_near(gap, near_s), "near_attack_top_benign": share_near(gap[top], near_s)}
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scores", default=None, help="folder that holds <dataset>/family/<fold>/knn~*.npz")
    ap.add_argument("--dataset", default=DS, help="fixed copy; the leaky one is <dataset>-leaky")
    ap.add_argument("--fold", default="bypass")
    ap.add_argument("--near-min", type=float, default=5.0)
    ap.add_argument("--out", default=str(REPO_ROOT / "results" / "experiments" / "diag_sentinel"))
    a = ap.parse_args()

    rel = Path("results/experiments/sweep/scores")
    roots = [Path(a.scores)] if a.scores else [Path(p) / rel for p in (os.environ.get("LZD_STORE"), REPO_ROOT) if p]
    proc = REPO_ROOT / "data" / "processed"
    res: dict = {}
    for copy, ds in (("fixed", a.dataset), ("leaky", f"{a.dataset}-leaky")):
        y = np.load(proc / ds / "is_attack.npy")
        t = next((np.load(p) for d in (ds, a.dataset) if (p := proc / d / "timestamp.npy").exists()), None)
        split = REPO_ROOT / "data" / "splits" / ds / "family" / a.fold
        for tf in ("raw", "slog", "quantile"):
            files = next((f for r in roots if (f := sorted((r / ds / "family" / a.fold).glob(f"knn~{tf}_seed*.npz")))), [])
            if files:
                res[f"{copy} {tf}"] = [one_run(f, split, y, t, 60 * a.near_min) for f in files]
    if not res:
        sys.exit("no saved k-NN scores in: " + ", ".join(map(str, roots)))

    def m(runs, get, scale=100.0, nd=1):
        v = [get(r) for r in runs]
        return "–" if any(x is None for x in v) else f"{scale * np.mean(v):.{nd}f}"

    lines = [f"# k-NN scores on the held-out {a.fold} fold", "", "Means over seeds.", "",
             "Detection (%) at a benign false-positive rate of:", "",
             "| data, input | " + " | ".join(f"{100 * f:g}%" for f in FPRS) + " |", "|---" * (len(FPRS) + 1) + "|"]
    lines += [f"| {k} | " + " | ".join(m(v, lambda r, f=f: r["tpr"][f"{f:g}"]) for f in FPRS) + " |" for k, v in res.items()]
    lines += ["", f"Scores, and the benign validation flows at or above the 1% threshold. 'Near an attack' = captured within "
              f"{a.near_min:g} min of a training attack.", "",
              "| data, input | seeds | 1% threshold | held-out score, 5/25/50/75/95th percentile | FPR to detect half | "
              "FPR to detect 90% | all benign near an attack % | top benign near an attack % |", "|---" * 8 + "|"]
    for k, v in res.items():
        q = " / ".join(m(v, lambda r, i=i: r["held_out_score_quantiles"][i], 1, 2) for i in range(len(QUANTILES)))
        lines.append(f"| {k} | {len(v)} | {m(v, lambda r: r['threshold'], 1, 3)} | {q} | {m(v, lambda r: r['fpr_for_half'], 100, 2)}% | "
                     f"{m(v, lambda r: r['fpr_for_90'], 100, 2)}% | {m(v, lambda r: r.get('near_attack_all_benign'))} | "
                     f"{m(v, lambda r: r.get('near_attack_top_benign'))} |")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "knn-scores.json").write_text(json.dumps(res, indent=1))
    (out / "knn-scores.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
