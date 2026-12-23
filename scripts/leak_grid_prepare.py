"""step 1: leaky and fixed feature caches + shared splits for the leaky-vs-fixed grid.

  python scripts/leak_grid_prepare.py bccc-cic-ids2017
  python scripts/leak_grid_prepare.py bccc-aposemat-iot-bot-2024

Reads the dataset with the audit loader (reusing the audit's Parquet sample when `sample_frac` matches), so
labels, capture time and the feature set are the audit's. Settings: configs/leak_grid.yaml.

Writes (git-ignored except meta.json):
  data/processed/<name>-grid-leaky/   X.npy (features as released), is_attack, label, family, time, columns.json
  data/processed/<name>-grid-fixed/   the same files (symlinks) + fix.json: IAT columns repaired on load
  data/splits/<name>-grid-leaky/      random/all, family/<fam>, extra/later; -grid-fixed is a symlink to it
  results/leak_grid/prep-<name>.json   counts, what the fix changed, leftover epoch values, attack months
Then scripts/run_baselines.py runs on --dataset <name>-grid-leaky and <name>-grid-fixed unchanged.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pandas as pd
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.leak_audit import load_or_sample  # noqa: E402
from src.audit.checks import UNITS, capture_window, prepare  # noqa: E402
from src.audit.io import get_spec  # noqa: E402
from src.data.config import REPO_ROOT  # noqa: E402
from src.data.features import IatFixView  # noqa: E402
from src.data.splits import group_holdout_splits, random_split, save_split  # noqa: E402

CONFIG = REPO_ROOT / "configs" / "leak_grid.yaml"
EPOCH0 = pd.Timestamp("1970-01-01")


def log(*a):
    print(*a, flush=True)


def load_config(path: Path, name: str) -> dict:
    cfg = yaml.safe_load(Path(path).read_text())
    if name not in cfg["datasets"]:
        sys.exit(f"{name!r} not in {path} (have: {', '.join(cfg['datasets'])})")
    ds = {**{k: v for k, v in cfg.items() if k != "datasets"}, **cfg["datasets"][name]}
    ds["name"] = name
    return ds


def family_of(label: pd.Series, y: np.ndarray, families: dict) -> np.ndarray:
    fam = {lab.lower(): f for f, labs in (families or {}).items() for lab in labs}
    return np.where(y == 1, label.map(fam).fillna(label).to_numpy(), "benign").astype(str)


def cap_families(fam: np.ndarray, cap: int | None, rng, benign_cap: int | None = None) -> np.ndarray:
    """Row mask keeping at most `cap` flows per attack family and at most `benign_cap` benign flows."""
    keep = np.ones(len(fam), bool)
    for f in np.unique(fam):
        cap_f = benign_cap if f == "benign" else cap
        if not cap_f:
            continue
        rows = np.flatnonzero(fam == f)
        if len(rows) > cap_f:
            keep[rows] = False
            keep[rng.choice(rows, cap_f, replace=False)] = True
    return keep


def cap_test(sp: dict, cap: int, rng) -> dict:
    """Random subsample of the test flows (held-out flows at the same rate) when the test set exceeds `cap`."""
    if cap and len(sp["test"]) > cap:
        te = np.sort(rng.choice(sp["test"], cap, replace=False))
        sp = {**sp, "test": te}
        if "test_unseen" in sp:
            sp["test_unseen"] = np.intersect1d(sp["test_unseen"], te)
    return sp


def fix_stats(X: np.ndarray, view: IatFixView, lo: float, hi: float, columns: list[str]) -> dict:
    """What the fix changes, and whether any feature still holds an epoch value afterwards."""
    cols = view.cols
    zeroed = nan = 0
    left = np.zeros(X.shape[1], np.int64)
    rows_leaky = np.zeros(len(X), bool)
    for i in range(0, len(X), 500_000):
        A = np.asarray(X[i:i + 500_000], np.float32)
        sub = A[:, cols]
        m = np.zeros(sub.shape, bool)
        for k in UNITS.values():
            m |= (sub >= lo * k) & (sub <= hi * k)
        rows_leaky[i:i + len(A)] = m.any(1)
        zeroed += int(m.sum())
        B = view.apply(A)
        nan += int((np.isnan(B[:, cols]) & ~np.isnan(sub)).sum())
        mm = np.zeros(B.shape, bool)
        for k in UNITS.values():
            mm |= (B >= lo * k) & (B <= hi * k)
        left += mm.sum(0)
    return {"values_set_to_fill": zeroed, "values_set_to_nan": nan,
            "flows_with_epoch_in_fixed_cols": round(float(rows_leaky.mean()), 5),
            "epoch_values_left_after_fix": {columns[j]: int(v) for j, v in enumerate(left) if v}}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset", help="name in configs/leak_grid.yaml")
    ap.add_argument("--config", default=str(CONFIG))
    ap.add_argument("--refresh", action="store_true", help="re-read the CSVs instead of the cached sample")
    a = ap.parse_args()
    cfg = load_config(Path(a.config), a.dataset)
    seed = int(cfg.get("seed", 0))
    rng = np.random.default_rng(seed)

    spec = get_spec(cfg.get("audit", a.dataset))
    sa = SimpleNamespace(sample_frac=float(cfg.get("sample_frac", 0.05)), seed=seed, refresh=a.refresh,
                         keep_attacks=bool(cfg.get("keep_attacks", False)))
    df, meta = load_or_sample(sa, spec)
    for c in df.columns:
        if str(df[c].dtype) == "string":
            df[c] = df[c].astype(object)
    d = prepare(df, spec)
    del df
    log(f"{len(d.y):,} flows, {int(d.y.sum()):,} attack, {d.X.shape[1]} features")

    fam = family_of(d.label, d.y, cfg.get("families"))
    keep = cap_families(fam, cfg.get("max_per_family"), rng, cfg.get("max_benign"))
    if (~keep).any():
        log(f"max_per_family / max_benign: {int((~keep).sum()):,} flows dropped")
    X = d.X.loc[keep].to_numpy(np.float32)
    columns = list(d.X.columns)
    y = d.y[keep].astype(np.int8)
    lab = d.label[keep].to_numpy(str)
    fam = fam[keep]
    t = d.t[keep] if d.t is not None else np.full(len(y), np.nan)
    del d

    # ---- caches
    fixc = cfg["fix"]
    lo, hi = capture_window(t)
    fcols = [j for j, c in enumerate(columns) if re.search(fixc["columns"], c)]
    if not fcols:
        sys.exit(f"no column matches fix.columns {fixc['columns']!r}")
    fix = {"cols": fcols, "col_names": [columns[j] for j in fcols], "lo": float(lo), "hi": float(hi),
           "fill": float(fixc.get("fill", 0.0)), "max_plausible": float(fixc.get("max_plausible", 1e6)),
           "window": [str(EPOCH0 + pd.Timedelta(seconds=lo)), str(EPOCH0 + pd.Timedelta(seconds=hi))]}
    leaky = REPO_ROOT / "data" / "processed" / f"{a.dataset}-grid-leaky"
    fixed = REPO_ROOT / "data" / "processed" / f"{a.dataset}-grid-fixed"
    for p in (leaky, fixed):
        if p.is_symlink() or p.is_file():
            p.unlink()
        elif p.exists():
            shutil.rmtree(p)
    # LZD_STORE (e.g. /path/to/storage/lzd, set in ~/.lzd_env): write the matrices there, off the home
    # quota, and link them into data/processed/.
    store = os.environ.get("LZD_STORE")
    if store:
        for p in (leaky, fixed):
            real = Path(store) / "processed" / p.name
            if real.exists():
                shutil.rmtree(real)
            real.mkdir(parents=True)
            p.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(real, p)
        log(f"LZD_STORE: caches in {Path(store) / 'processed'}")
    else:
        leaky.mkdir(parents=True)
    np.save(leaky / "X.npy", X)
    np.save(leaky / "is_attack.npy", y)
    np.save(leaky / "label.npy", lab)
    np.save(leaky / "family.npy", fam)
    np.save(leaky / "time.npy", t.astype(np.float64))
    (leaky / "columns.json").write_text(json.dumps(columns))
    fixed.mkdir(parents=True, exist_ok=True)
    for f in ("X.npy", "is_attack.npy", "label.npy", "family.npy", "time.npy", "columns.json"):
        os.symlink(os.path.relpath(leaky / f, fixed), fixed / f)
    (fixed / "fix.json").write_text(json.dumps(fix, indent=1))
    stats = fix_stats(X, IatFixView(X, fix), lo, hi, columns)
    log(f"fix: {len(fcols)} IAT columns; {stats}")

    # ---- splits (written once, shared by both copies)
    s = cfg["split"]
    dfm = pd.DataFrame({"label": lab, "is_attack": y, "family": fam})
    sroot = REPO_ROOT / "data" / "splits" / f"{a.dataset}-grid-leaky"
    sfix = REPO_ROOT / "data" / "splits" / f"{a.dataset}-grid-fixed"
    for p in (sroot, sfix):
        if p.is_symlink():
            p.unlink()
        elif p.exists():
            shutil.rmtree(p)
    base = {"dataset": a.dataset, "n_rows": int(len(y)), "seed": seed, "grid": True}
    cap = int(cfg.get("test_cap", 0))
    sizes = {}
    sp = cap_test(random_split(dfm, seed, s["test_frac"], s["val_frac"]), cap, rng)
    save_split(sp, sroot / "random", {**base, "protocol": "random"})
    sizes["random/all"] = {k: int(len(v)) for k, v in sp.items()}
    for g, sp in group_holdout_splits(dfm, "family", seed, s["test_frac"], s["val_frac"],
                                      s["benign_test_frac"]).items():
        if g not in (cfg.get("families") or {}):
            log(f"family fold {g}: not a configured family, kept as a known attack only")
            continue
        if len(sp["test_unseen"]) < int(cfg.get("min_unseen", 100)):
            log(f"family fold {g}: only {len(sp['test_unseen'])} flows, skipped")
            continue
        sp = cap_test(sp, cap, rng)
        save_split(sp, sroot / "family" / g, {**base, "protocol": "family", "held_out": g})
        sizes[f"family/{g}"] = {k: int(len(v)) for k, v in sp.items()}

    att = y == 1
    later = cfg.get("later") or {}
    if "cut" in later:
        cut = (pd.Timestamp(later["cut"]) - EPOCH0).total_seconds()
    else:
        cut = float(np.nanquantile(t[att], float(later.get("quantile", 0.75))))
    grp = np.where(att, "known", "benign").astype(object)
    grp[att & (t >= cut)] = "later"          # attacks without a usable time stay known
    # exclude_families: attack families left out of this fold altogether (neither trained on nor tested), e.g.
    # IoT-Bot Gafgyt, which every model detects at 100% and which was captured after all Mirai.
    excl = att & np.isin(fam, [str(f) for f in later.get("exclude_families", [])])
    rows = np.flatnonzero(~excl)             # benign rows all kept, in order: same benign test slice as the other folds
    dfm["grp"] = grp
    sub = dfm.iloc[rows].reset_index(drop=True)
    if (sub["grp"] == "later").sum() >= int(cfg.get("min_unseen", 100)) and (sub["grp"] == "known").sum() > 0:
        sp = group_holdout_splits(sub, "grp", seed, s["test_frac"], s["val_frac"], s["benign_test_frac"])["later"]
        sp = {k: rows[v] for k, v in sp.items()}
        sp = cap_test(sp, cap, rng)
        held = pd.Series(lab[sp["test_unseen"]]).value_counts().to_dict()
        save_split(sp, sroot / "extra" / "later",
                   {**base, "protocol": "extra", "held_out": "later",
                    "cut": str(EPOCH0 + pd.Timedelta(seconds=cut)), "held_out_labels": held,
                    "excluded_families": later.get("exclude_families", []), "excluded_flows": int(excl.sum())})
        sizes["extra/later"] = {k: int(len(v)) for k, v in sp.items()}
        log(f"later: cut {EPOCH0 + pd.Timedelta(seconds=cut)}, held out {held}")
    else:
        log("later: too few or no known attacks on one side of the cut, fold skipped")
    os.symlink(os.path.relpath(sroot, sfix.parent), sfix)

    # ---- report
    months = pd.DataFrame({"fam": fam[att], "m": pd.to_datetime(t[att], unit="s", errors="coerce").strftime("%Y-%m")})
    rep = {"dataset": a.dataset, "audit": spec.name, "sample": meta.get("sample_frac"), "n_flows": int(len(y)),
           "n_attack": int(att.sum()), "n_features": len(columns), "labels": pd.Series(lab).value_counts().to_dict(),
           "families": pd.Series(fam).value_counts().to_dict(), "fix": {k: v for k, v in fix.items() if k != "cols"},
           "fix_stats": stats, "splits": sizes,
           "attack_months": months.groupby(["fam", "m"]).size().unstack(fill_value=0).to_dict(orient="index")}
    out = REPO_ROOT / "results" / "leak_grid" / f"prep-{a.dataset}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rep, indent=1, default=str))
    log(f"Wrote {leaky}, {fixed}, {sroot} and {out}")


if __name__ == "__main__":
    main()
