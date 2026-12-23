"""Can detectors find attacks by *when* they happened? A targeted check of the attack time windows.

Each attack scenario was captured in its own time window while benign traffic spans the whole capture.
If benign traffic inside those windows looks different from benign traffic outside them, a model can
partly learn "attack period" instead of "attack behaviour". This script measures that directly.

python scripts/time_window_check.py --config configs/data/cloud_ddos_2024.yaml --data-dir /path/to/merged_CSVs.csv

Needs: make_splits.py (feature cache). Reads only the timestamp and label columns from the CSV and checks
that its rows line up with the cache. Writes results/tables/time-window-check-<dataset>.md.

Part 1 (features only): attack windows per scenario from flow timestamps; benign activity mix inside vs.
    outside the windows; how well a classifier separates benign flows inside the windows from benign flows
    (a) anywhere else and (b) at the same hours of day outside the windows. AUROC near 0.5 = no window
    signal. (b) high while (a) is high says the difference is specific to the attack windows, not time of day.
Part 2 (needs saved scores from run_baselines.py / step 4 runners): each detector's false-positive rate on
    benign test flows inside vs. outside the attack windows, and, for holdout folds, inside the held-out
    attack's own windows. A detector that flags in-window benign traffic more often is using the window.
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import train_test_split

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.diagnose_baselines import col_auc  # noqa: E402
from src.data.config import REPO_ROOT, load_config  # noqa: E402
from src.data.features import load_feature_cache  # noqa: E402
from src.eval.metrics import flag_prob, operating_point  # noqa: E402
from src.data.leakage import to_epoch_seconds  # noqa: E402
from src.data.load import normalize_name, read_flows  # noqa: E402


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def md(df: pd.DataFrame, **kw) -> str:
    return df.astype(object).where(df.notna(), "").to_markdown(**kw) if len(df) else "_(nothing to report)_"


def utc(s: float) -> str:
    return pd.to_datetime(s, unit="s").strftime("%m-%d %H:%M")


def load_times(cfg: dict, time_col: str, cache: dict) -> np.ndarray:
    """Unix seconds per cached row, read with the same loader (so the same rows are dropped)."""
    keep = {time_col, *cfg["label_col_candidates"], cfg.get("binary_col") or ""}
    df = read_flows({**cfg, "iat_fix": None}, usecols=lambda c: normalize_name(c) in keep)  # no IAT columns read
    if time_col not in df.columns:
        sys.exit(f"No {time_col!r} column in the CSV")
    if len(df) != len(cache["label"]) or not np.array_equal(df["label"].to_numpy(str), cache["label"]):
        sys.exit("CSV rows do not line up with the feature cache: rebuild it with make_splits.py")
    t = to_epoch_seconds(df[time_col]).to_numpy(float)
    log(f"timestamps: {len(t):,} rows, {np.isnan(t).mean():.2%} unparsable, {utc(np.nanmin(t))} to {utc(np.nanmax(t))} UTC")
    return t


def attack_windows(t: np.ndarray, lab: np.ndarray, y: np.ndarray, q: float) -> pd.DataFrame:
    rows = []
    for lb in sorted(np.unique(lab[y == 1])):
        tt = t[(lab == lb) & ~np.isnan(t)]
        lo, hi = np.quantile(tt, [q, 1 - q])
        rows.append({"scenario": lb, "start": lo, "end": hi, "n": len(tt)})
    return pd.DataFrame(rows).sort_values("start")


def in_windows(t: np.ndarray, wins: pd.DataFrame) -> np.ndarray:
    m = np.zeros(len(t), bool)
    for lo, hi in zip(wins["start"], wins["end"]):
        m |= (t >= lo) & (t <= hi)
    return m


def separability(X, pos: np.ndarray, neg: np.ndarray, cols, n: int, rng) -> dict:
    pos = rng.choice(pos, min(n, len(pos)), replace=False)
    neg = rng.choice(neg, min(n, len(neg)), replace=False)
    idx = np.concatenate([pos, neg])
    order = np.argsort(idx)
    Xs = np.asarray(X[idx[order]], np.float32)
    ys = np.r_[np.ones(len(pos)), np.zeros(len(neg))][order]
    Xa, Xb, ya, yb = train_test_split(Xs, ys, test_size=0.5, random_state=0, stratify=ys)
    clf = HistGradientBoostingClassifier(max_iter=300, random_state=0).fit(Xa, ya)
    auc = roc_auc_score(yb, clf.predict_proba(Xb)[:, 1])
    single = col_auc(Xs[ys == 1], Xs[ys == 0])
    top = np.argsort(-np.abs(single - 0.5))[:5]
    return {"n in-window": len(pos), "n comparison": len(neg), "AUROC (HistGB, held-out half)": round(float(auc), 3),
            "top single features (AUROC)": ", ".join(f"{cols[j]} ({single[j]:.2f})" for j in top)}


def part1(c: dict, t: np.ndarray, wins: pd.DataFrame, inw: np.ndarray, n: int) -> list[str]:
    y, lab, cols = c["is_attack"], c["label"], c["columns"]
    known = ~np.isnan(t)
    ben = (y == 0) & known
    hour = np.floor((t % 86400) / 3600)
    win_hours = np.unique(hour[ben & inw])
    same_hours = ben & ~inw & np.isin(hour, win_hours)

    w = wins.assign(start=wins["start"].map(utc), end=wins["end"].map(utc))
    out = ["## Part 1: attack windows and benign traffic inside them", "",
           "Windows per attack scenario: 0.5th to 99.5th percentile of its flow timestamps (UTC). Benign flows "
           "inside any window count as in-window.", "", md(w, index=False), "",
           f"Benign flows with a timestamp: {ben.sum():,}; in-window: {(ben & inw).sum():,} "
           f"({(ben & inw).sum() / ben.sum():.1%}); same hours of day ({int(win_hours.min())}:00 to "
           f"{int(win_hours.max()) + 1}:00 UTC) outside the windows: {same_hours.sum():,}.", ""]

    mix = pd.DataFrame({"in-window": pd.Series(lab[ben & inw]).value_counts(normalize=True),
                        "outside": pd.Series(lab[ben & ~inw]).value_counts(normalize=True),
                        "same hours, outside": pd.Series(lab[same_hours]).value_counts(normalize=True)})
    out += ["### Benign activity mix (share of benign flows)", "", md((100 * mix).round(1)), ""]

    rng = np.random.default_rng(0)
    rows = []
    for name, neg in [("(a) in-window vs. all other benign", ben & ~inw),
                      ("(b) in-window vs. same hours of day, outside windows", same_hours)]:
        if neg.sum() < 100 or (ben & inw).sum() < 100:
            continue
        r = separability(c["X"], np.flatnonzero(ben & inw), np.flatnonzero(neg), cols, n, rng)
        rows.append({"comparison": name, **r})
        log(f"part 1 {name}: AUROC {r['AUROC (HistGB, held-out half)']}")
    out += ["### Can benign in-window flows be told apart from the rest?", "",
            "A gradient-boosted classifier on the model features, trained on half the sample and scored on the "
            "other half. AUROC near 0.5: no window signal. High (a) and low (b): the difference is time of day. "
            "High (b): something specific to the attack windows (e.g. side effects of the attack on benign "
            "traffic, or scheduled benign activity), which a detector could exploit.", "",
            md(pd.DataFrame(rows), index=False), ""]
    return out


def part2(c: dict, t: np.ndarray, wins: pd.DataFrame, inw: np.ndarray, dataset: str, fpr: float) -> list[str]:
    root = REPO_ROOT / "results" / "scores" / dataset
    files = sorted(root.rglob("*.npz"))
    out = ["## Part 2: detector false positives inside vs. outside the attack windows", ""]
    if not files:
        return out + ["_No saved scores yet: run the baselines first, then rerun this script._", ""]
    y, lab = c["is_attack"], c["label"]
    known = ~np.isnan(t)
    win_of = {r.scenario: (r.start, r.end) for r in wins.itertuples()}
    rows = []
    for p in files:
        proto, fold = p.parent.parent.name, p.parent.name
        model = p.stem.rsplit("_seed", 1)[0]
        z = np.load(p)
        idx, s = z["test_idx"], z["test"]
        op = operating_point(z["val_benign"], fpr)
        ben = (y[idx] == 0) & known[idx]
        flag = flag_prob(s, op)   # expected flag rate (randomized ties, exact validation FPR)
        row = {"protocol": proto, "fold": fold, "model": model,
               "FPR outside": flag[ben & ~inw[idx]].mean(), "FPR in-window": flag[ben & inw[idx]].mean(),
               "n in-window": int((ben & inw[idx]).sum())}
        if proto != "random":
            held = np.load(REPO_ROOT / "data" / "splits" / dataset / proto / fold / "test_unseen.npy")
            hw = np.zeros(len(idx), bool)
            for lb in (x for x in np.unique(lab[held]) if x in win_of):
                lo, hi = win_of[lb]
                hw |= (t[idx] >= lo) & (t[idx] <= hi)
            row["FPR in held-out window"] = flag[ben & hw].mean() if (ben & hw).any() else np.nan
            row["n held-out window"] = int((ben & hw).sum())
        rows.append(row)
    d = pd.DataFrame(rows)
    d["ratio in/out"] = d["FPR in-window"] / d["FPR outside"].where(d["FPR outside"] > 0)
    num = ["FPR outside", "FPR in-window", "ratio in/out", "FPR in held-out window"]
    num = [m for m in num if m in d]
    summ = d.groupby(["protocol", "model"])[num].mean().round(4).reset_index()
    out += [f"Threshold at FPR {fpr:g} on benign validation flows, as in the main results. Mean over seeds and "
            "folds. A ratio well above 1 means the detector flags benign traffic more often while attacks were "
            "running. `FPR in held-out window` uses only the windows of the attack held out in that fold: a "
            "detector that keys on time flags benign traffic there too.", "", md(summ, index=False), ""]
    fam = d[d["protocol"] == "family"]
    if len(fam):
        per = fam.groupby(["fold", "model"])[num + ["n in-window", "n held-out window"]].mean().round(4).reset_index()
        out += ["### Family folds", "", md(per, index=False), ""]
    log(f"part 2: {len(files)} score files")
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--data-dir")
    ap.add_argument("--time-col", default="timestamp")
    ap.add_argument("--fpr", type=float, default=0.01)
    ap.add_argument("--quantile", type=float, default=0.005, help="trim per scenario when building windows")
    ap.add_argument("--sample", type=int, default=50_000, help="flows per group in part 1")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()

    cfg = load_config(a.config, a.data_dir)
    c = load_feature_cache(REPO_ROOT / "data" / "processed" / cfg["name"])
    t = load_times(cfg, a.time_col, c)
    wins = attack_windows(t, c["label"], c["is_attack"], a.quantile)
    inw = in_windows(t, wins) & ~np.isnan(t)

    out = [f"# Attack time-window check: {cfg['name']}", "",
           f"Generated {time.strftime('%Y-%m-%d %H:%M')} by `scripts/time_window_check.py`.", ""]
    out += part1(c, t, wins, inw, a.sample)
    out += part2(c, t, wins, inw, cfg["name"], a.fpr)
    dst = Path(a.out) if a.out else REPO_ROOT / "results" / "tables" / f"time-window-check-{cfg['name']}.md"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text("\n".join(out))
    log(f"Wrote {dst}")


if __name__ == "__main__":
    main()
