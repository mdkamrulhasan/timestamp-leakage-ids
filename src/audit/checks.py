"""Leak checks T1-T5 and the time oracle.

T1 explicit time:   columns named like a timestamp/start/end, and whether the usual drop list misses them.
T2 sentinel:        feature values that are absolute times (s/ms/us/ns) inside the capture period, and
                    values that equal the flow's own capture time ("the diagonal"). Leak strength when found.
T3 monotone proxy:  Spearman rho of every feature with capture time (benign flows), R^2 of predicting
                    benign capture time from all features, and whether file order follows time.
T4 schedule:        per-label capture windows; can a classifier tell benign flows inside attack windows
                    from benign flows outside them, also with hour-of-day matched controls?
T5 split:           detector (gradient boosting, attack vs. benign) on a random split vs. time-blocked splits
                    (blocks of 1/10/60 min assigned to train or test at random); the gap is what temporal
                    adjacency adds.
Time oracle:   AUROC / TPR@1%FPR of the label predicted from capture time alone (random split,
                    blocked split, hour of day), overall and per attack label.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import train_test_split

from src.audit.io import (DEFAULT_DROP, IDENTITY, LABEL_CANDIDATES, DatasetSpec, _is_benign, detect_flag,
                          detect_label, detect_time, time_like_columns)
from src.data.leakage import time_predictability

DAY = 86400.0
UNITS = {"s": 1.0, "ms": 1e3, "us": 1e6, "ns": 1e9}
BROAD = (1.26e9, 1.9e9)          # 2010-2030, used when the dataset has no capture-time column
PLAUSIBLE = (7.9e8, 2.06e9)     # 1995-2035, Unix seconds
THRESH = {"t2_flows": 0.001, "t3_rho": 0.9, "t3_r2": 0.8, "t4_auroc": 0.75, "t5_gap": 0.05, "oracle": 0.9}


@dataclass
class AuditData:
    label: pd.Series                 # lower-case class name
    y: np.ndarray                    # 1 = attack
    X: pd.DataFrame                  # numeric features as released (identity, time and label columns removed)
    t: np.ndarray | None             # capture time, Unix seconds (NaN where missing)
    raw: pd.DataFrame                # all sampled columns (for T1)
    source_file: pd.Series
    row_in_file: pd.Series
    info: dict = field(default_factory=dict)


def prepare(df: pd.DataFrame, spec: DatasetSpec) -> AuditData:
    info = {}
    lc, how = detect_label(df, spec)
    if lc is None and how == "file name":
        lab = df["source_file"].str.replace(r"\.csv$", "", regex=True, flags=re.I).str.lower()
    elif lc is None:
        raise SystemExit(f"{spec.name}: no label column found; set label_col in configs/audit/datasets.yaml. "
                         f"Columns: {list(df.columns)[:60]}")
    else:
        lab = df[lc].astype(str).str.strip().str.lower()
    info["label_col"], info["label_how"] = lc or "source_file", how
    keep = lab.ne(str(lc)) & ~lab.isin(["nan", "<na>", "none", ""]) & ~lab.isin([x.lower() for x in spec.drop_labels])
    info["dropped_rows"] = int((~keep).sum())
    df, lab = df[keep].reset_index(drop=True), lab[keep].reset_index(drop=True)
    fc = detect_flag(df, spec, lc)
    info["flag_col"] = fc
    if fc:   # benign vs. attack from the flag column; the class column names the attack
        y = (~_is_benign(df[fc], spec.benign)).astype(int).to_numpy()
        ct = pd.crosstab(lab, y)
        info["label_vs_flag"] = {str(k): {int(c): int(v) for c, v in row.items()} for k, row in ct.iterrows()}
    else:
        y = (~_is_benign(lab, spec.benign)).astype(int).to_numpy()
    if y.min() == y.max():
        raise SystemExit(f"{spec.name}: only one class after labelling ({lab.unique()[:10]}); check label_col/benign")

    tc, t, thow = detect_time(df, spec)
    info["time_col"], info["time_how"] = tc, thow
    if t is not None:      # e.g. 1970-01-01 placeholders: one of them would stretch every time window to 48 years
        bad = t.notna() & ~t.between(PLAUSIBLE[0], PLAUSIBLE[1])
        info["time_implausible_rows"] = int(bad.sum())
        t = t.mask(bad)
        # Rows whose timestamp is present but unusable (no calendar date, unparsable, implausible), per file:
        # a data-quality finding; these rows are left out of every time-based check.
        present = df[tc].notna() & df[tc].astype(str).str.strip().ne("")
        unusable = present & t.isna()
        per = pd.DataFrame({"f": df["source_file"], "u": unusable, "p": present}).groupby("f").sum()
        info["time_unusable_rows"] = int(unusable.sum())
        info["time_unusable_by_file"] = {f: {"unusable": int(r.u), "of": int(r.p)} for f, r in per.iterrows() if r.u}
    t1 = sorted(set(time_like_columns(df.columns)) | ({tc} if tc else set()))
    info["t1_cols"] = t1

    labelish = [c for c in LABEL_CANDIDATES if c in df.columns and _is_benign(df[c].dropna(), spec.benign).any()]
    excl = set(t1) | set(labelish) | {lc, fc} | {c for c in df.columns if re.search(IDENTITY, c)}
    num = df.drop(columns=[c for c in excl if c in df.columns])
    num = num.apply(lambda s: s if pd.api.types.is_numeric_dtype(s) else pd.to_numeric(s, errors="coerce"))
    # float32 halves memory (cPacket: ~330 columns x millions of flows); epoch values keep ~2 min precision,
    # far inside the 1 h tolerance of the T2 diagonal test.
    num = num.loc[:, num.notna().mean() > 0.5].replace([np.inf, -np.inf], np.nan).astype(np.float32)
    num = num.loc[:, num.nunique() > 1]
    info["excluded_cols"] = sorted(c for c in excl if c in df.columns)
    return AuditData(label=lab, y=y, X=num, t=None if t is None else t.to_numpy(float), raw=df,
                     source_file=df["source_file"], row_in_file=df.get("row_in_file", pd.Series(np.arange(len(df)))),
                     info=info)


# ---------------------------------------------------------------- helpers
def tpr_at(y, s, fpr=0.01) -> float:
    thr = np.quantile(s[y == 0], 1 - fpr)
    return float((s[y == 1] > thr).mean())


def _model(seed):
    return HistGradientBoostingClassifier(max_iter=200, random_state=seed)


def fit_score(Xa, ya, Xb, yb, seed=0) -> dict:
    if len(np.unique(ya)) < 2 or len(np.unique(yb)) < 2 or (yb == 0).sum() < 100:
        return {"skipped": "a split lacks a class (or <100 benign test flows)"}
    m = _model(seed).fit(np.asarray(Xa, np.float32), ya)
    s = m.predict_proba(np.asarray(Xb, np.float32))[:, 1]
    return {"auroc": round(float(roc_auc_score(yb, s)), 4), "tpr_1pct": round(tpr_at(yb, s), 4),
            "n_test": int(len(yb)), "attack_test": int(yb.sum())}


def cap_index(y: np.ndarray, max_rows: int, rng) -> np.ndarray:
    """At most `max_rows` rows; the minority class is kept whole up to half the budget."""
    n = len(y)
    if n <= max_rows:
        return np.arange(n)
    pos, neg = np.flatnonzero(y == 1), np.flatnonzero(y == 0)
    small, big = (pos, neg) if len(pos) < len(neg) else (neg, pos)
    ks = min(len(small), max_rows // 2)
    return np.sort(np.concatenate([rng.choice(small, ks, replace=False), rng.choice(big, max_rows - ks, replace=False)]))


def random_split(X, y, seed, idx=None):
    idx = np.arange(len(y)) if idx is None else idx
    a, b = train_test_split(idx, test_size=0.5, random_state=seed, stratify=y[idx])
    return a, b


def block_split(t, y, idx, block_min, seed, test_frac=0.5, tries=50):
    """Assign whole time blocks to train or test at random; retried until both sides hold both classes."""
    tt = t[idx]
    blocks = np.floor((tt - np.nanmin(tt)) / (block_min * 60)).astype(np.int64)
    ub = np.unique(blocks)
    for k in range(tries):
        rng = np.random.default_rng(seed + k)
        test_blocks = ub[rng.random(len(ub)) < test_frac]
        te = np.isin(blocks, test_blocks)
        if all(len(np.unique(y[idx][m])) == 2 for m in (te, ~te)):
            return idx[~te], idx[te], len(ub)
    return None, None, len(ub)


def _fmt_t(x):
    return pd.to_datetime(x, unit="s").strftime("%Y-%m-%d %H:%M") if np.isfinite(x) else ""


# ---------------------------------------------------------------- T1
def check_t1(d: AuditData) -> dict:
    rows = []
    for c in d.info["t1_cols"]:
        v = pd.to_numeric(d.raw[c], errors="coerce")
        rho = None
        if d.t is not None and v.notna().mean() > 0.5:
            rho = round(float(pd.Series(v).corr(pd.Series(d.t), method="spearman")), 3)
        rows.append({"column": c, "numeric": bool(v.notna().mean() > 0.5), "spearman_with_time": rho,
                     "caught_by_default_drop": bool(re.search(DEFAULT_DROP, c))})
    missed = [r["column"] for r in rows if not r["caught_by_default_drop"]]
    return {"columns": rows, "missed_by_default_drop": missed, "flag": "present" if rows else "none",
            "time_col": d.info["time_col"], "time_parse": d.info["time_how"]}


# ---------------------------------------------------------------- T2
def capture_window(t) -> tuple[float, float]:
    """Capture period +/- 30 days, from the 0.1% / 99.9% quantiles so stray timestamps cannot widen it."""
    lo, hi = np.nanquantile(t, [0.001, 0.999])
    return lo - 30 * DAY, hi + 30 * DAY


def check_t2(d: AuditData, max_rows: int, seed: int, strength: bool = True) -> tuple[dict, list[str]]:
    X = d.X
    if d.t is not None and np.isfinite(d.t).any():
        lo, hi = capture_window(d.t)
        window = f"capture period +/- 30 days ({_fmt_t(lo)} .. {_fmt_t(hi)})"
    else:
        lo, hi = BROAD
        window = "2010-2030 (no capture-time column)"
    rows, any_win, any_diag = {}, np.zeros(len(X), bool), np.zeros(len(X), bool)
    for c in X.columns:
        v = X[c].to_numpy()
        best_u, best_w, diag, offs, file_offs = None, 0.0, np.zeros(len(v), bool), {}, {}
        for u, k in UNITS.items():
            w = (v >= lo * k) & (v <= hi * k)
            if w.any():
                any_win |= w
                if w.mean() > best_w:
                    best_u, best_w = u, float(w.mean())
                if d.t is not None:
                    off, on, per = diagonal(v / k, d.t, w, d.source_file.to_numpy())
                    diag |= on
                    if on.any():
                        offs[u] = off
                        file_offs[u] = per
        if best_u:
            any_diag |= diag
            rows[c] = {"unit": best_u, "share_in_window": round(best_w, 5),
                       "share_on_diagonal": round(float(diag[np.isfinite(d.t)].mean()), 5) if d.t is not None else None,
                       "clock_offset_h": round(offs[best_u] / 3600, 2) if best_u in offs else None}
            per = {f: round(o / 3600, 2) for f, o in file_offs.get(best_u, {}).items()}
            if 1 < len(set(per.values())) and len(per) <= 50:
                rows[c]["clock_offset_h_by_file"] = per
    # Suspects (zeroed for leak strength, dropped for the "without T2" R^2): columns where >= 0.1% of values are
    # the flow's own capture time. A counter or rate that happens to land in the window is listed, not suspected.
    suspects = ([c for c, r in rows.items() if r["share_on_diagonal"] >= THRESH["t2_flows"]] if d.t is not None
                else list(rows))
    flows = any_diag if d.t is not None else any_win
    y = d.y
    has_t = np.isfinite(d.t) if d.t is not None else np.ones(len(y), bool)   # diagonal needs a usable time
    res = {"window": window, "columns": dict(sorted(rows.items(), key=lambda kv: -kv[1]["share_in_window"])),
           "n_columns_in_window": len(rows), "n_suspect_columns": len(suspects), "suspects": suspects,
           "flows_with_epoch_value": round(float(any_win.mean()), 5),
           "flows_on_diagonal": round(float(any_diag[has_t].mean()), 5) if d.t is not None else None,
           "flows_on_diagonal_benign": round(float(flows[(y == 0) & has_t].mean()), 5),
           "flows_on_diagonal_attack": round(float(flows[(y == 1) & has_t].mean()), 5)}
    share = res["flows_on_diagonal"] if d.t is not None else res["flows_with_epoch_value"]
    res["flag"] = "LEAK" if share > THRESH["t2_flows"] else "clean"
    if suspects and strength:
        rng = np.random.default_rng(seed)
        idx = cap_index(y, max_rows, rng)
        a, b = random_split(None, y, seed, idx)
        fixed = zero_epoch(X.iloc[idx], suspects, lo, hi).reindex(X.index)
        st = {"(a) suspect columns only, raw": fit_score(X.loc[a, suspects], y[a], X.loc[b, suspects], y[b], seed),
              "(b) suspect columns only, epoch -> 0": fit_score(fixed.loc[a, suspects], y[a], fixed.loc[b, suspects], y[b], seed),
              "(c) all features, raw": fit_score(X.loc[a], y[a], X.loc[b], y[b], seed),
              "(d) all features, epoch -> 0": fit_score(fixed.loc[a], y[a], fixed.loc[b], y[b], seed)}
        res["strength"] = st
    return res, suspects


def _offset(diff) -> float:
    off = float(np.round(np.median(diff) / 900) * 900)
    return off if abs(off) <= 14 * 3600 else 0.0


def diagonal(vs: np.ndarray, t: np.ndarray, w: np.ndarray, groups: np.ndarray | None = None,
             tol: float = 3600.0, min_rows: int = 100) -> tuple[float, np.ndarray, dict]:
    """Rows where a feature value (in seconds) equals the flow's own capture time, up to a clock offset: flow
    meters write epoch values in UTC while the timestamp column is often local time (Cloud-DDoS-2024: 5 h).
    The offset is the median difference, rounded to 15 min, if it is within +/- 14 h. A flow one hour off that
    offset also counts: the daylight-saving hour (Aposemat: Mirai and Benign files, captured in winter, +5 h;
    Gagfyt, captured in September, +4 h). Per-file offsets (files with >= min_rows values) are returned for the
    report only, so a small file cannot set its own offset and match a stray value."""
    m = w & np.isfinite(t)
    on = np.zeros(len(vs), bool)
    if not m.any():
        return 0.0, on, {}
    diff = vs[m] - t[m]
    off = _offset(diff)
    e = np.abs(diff - off)
    on[m] = np.minimum(e, np.abs(e - 3600)) < tol
    by_file = {}
    if groups is not None:
        g = pd.Series(diff).groupby(np.asarray(groups)[m])
        med = g.median()[g.size() >= min_rows]
        by_file = {str(k): _offset([v]) for k, v in med.items()}
    return off, on, by_file


def zero_epoch(X: pd.DataFrame, cols, lo, hi) -> pd.DataFrame:
    X = X.copy()
    for c in cols:
        v = X[c]
        m = np.zeros(len(v), bool)
        for k in UNITS.values():
            m |= ((v >= lo * k) & (v <= hi * k)).to_numpy()
        X[c] = v.mask(m, 0.0)
    return X


# ---------------------------------------------------------------- T3
def check_t3(d: AuditData, suspects: list[str], seed: int, n: int = 100_000) -> dict:
    if d.t is None:
        return {"skipped": "no capture-time column", "flag": "n/a"}
    rng = np.random.default_rng(seed)
    ben = np.flatnonzero((d.y == 0) & np.isfinite(d.t))
    ben = np.sort(rng.choice(ben, min(n, len(ben)), replace=False))
    rho = d.X.iloc[ben].corrwith(pd.Series(d.t[ben], index=d.X.index[ben]), method="spearman").dropna()
    top = rho.abs().sort_values(ascending=False).head(10)
    tdf = pd.DataFrame({"timestamp": d.t, "is_attack": d.y})
    r2_all = time_predictability(tdf, d.X, seed=seed)
    rest = d.X.drop(columns=suspects)
    r2_clean = time_predictability(tdf, rest, seed=seed) if suspects and rest.shape[1] else None
    order = []
    for f, g in pd.DataFrame({"f": d.source_file, "r": d.row_in_file, "t": d.t}).dropna().groupby("f"):
        if len(g) >= 100 and g["t"].nunique() > 1:
            order.append((len(g), g["r"].corr(g["t"], method="spearman")))
    w = sum(k for k, _ in order)
    res = {"top_rho_benign": {c: round(float(rho[c]), 4) for c in top.index},
           "max_abs_rho": round(float(top.iloc[0]), 4) if len(top) else 0.0,
           "monotone_columns": [c for c in top.index if abs(rho[c]) >= THRESH["t3_rho"]],
           "r2_benign_time": r2_all, "r2_benign_time_without_t2": r2_clean,
           "file_order_rho": round(float(sum(k * r for k, r in order) / w), 4) if w else None}
    r2 = r2_all.get("r2_benign_time", 0) if isinstance(r2_all, dict) else 0
    res["flag"] = "LEAK" if res["monotone_columns"] else ("warn" if r2 >= THRESH["t3_r2"] else "clean")
    return res


# ---------------------------------------------------------------- T4
def check_t4(d: AuditData, max_rows: int, seed: int, win_min: int = 5) -> dict:
    if d.t is None:
        return {"skipped": "no capture-time column", "flag": "n/a"}
    ok = np.isfinite(d.t)
    sch = pd.DataFrame({"label": d.label[ok].to_numpy(), "t": d.t[ok]})
    rows = []
    for lab, g in sch.groupby("label"):
        ts = np.sort(g["t"].to_numpy())
        runs = int((np.diff(ts) > 1800).sum() + 1)
        rows.append({"label": lab, "count": len(ts), "start": _fmt_t(ts[0]), "end": _fmt_t(ts[-1]),
                     "span_h": round((ts[-1] - ts[0]) / 3600, 2), "windows_gap30min": runs})
    t0 = np.nanmin(d.t)
    b = np.full(len(d.t), -1, np.int64)
    b[ok] = np.floor((d.t[ok] - t0) / (win_min * 60)).astype(np.int64)
    att_bins = pd.Series(b[(d.y == 1) & ok]).value_counts()
    win_bins = set(att_bins[att_bins >= 2].index)
    inw = np.isin(b, list(win_bins))
    ben = (d.y == 0) & ok
    res = {"schedule": rows, "window_min": win_min, "attack_bins": len(win_bins),
           "benign_in_windows": round(float(inw[ben].mean()), 4) if ben.any() else None}
    yy = inw[ben].astype(int)
    idx_b = np.flatnonzero(ben)
    rng = np.random.default_rng(seed)
    if min(yy.sum(), (1 - yy).sum()) < 200:
        res["skipped"] = "fewer than 200 benign flows inside or outside attack windows"
        res["flag"] = "n/a"
        return res
    sub = cap_index(yy, max_rows, rng)
    a, bb = random_split(None, yy, seed, sub)
    res["in_window_auroc"] = fit_score(d.X.iloc[idx_b[a]], yy[a], d.X.iloc[idx_b[bb]], yy[bb], seed)
    # hour-of-day matched: per hour, equal numbers of inside and outside benign flows
    hod = ((d.t[idx_b] % DAY) // 3600).astype(int)
    keep = []
    for h in np.unique(hod):
        i_in, i_out = np.flatnonzero((hod == h) & (yy == 1)), np.flatnonzero((hod == h) & (yy == 0))
        k = min(len(i_in), len(i_out))
        if k:
            keep += [rng.choice(i_in, k, replace=False), rng.choice(i_out, k, replace=False)]
    if keep and len(np.concatenate(keep)) >= 400:
        m = cap_index(yy[np.concatenate(keep)], max_rows, rng)
        sel = np.sort(np.concatenate(keep)[m])
        a, bb = random_split(None, yy, seed, sel)
        res["in_window_auroc_hour_matched"] = fit_score(d.X.iloc[idx_b[a]], yy[a], d.X.iloc[idx_b[bb]], yy[bb], seed)
    else:
        res["in_window_auroc_hour_matched"] = {"skipped": "attack windows share no hours with other benign traffic"}
    ref = res["in_window_auroc_hour_matched"].get("auroc", res["in_window_auroc"].get("auroc", 0))
    res["flag"] = "risk" if ref >= THRESH["t4_auroc"] else "low"
    return res


# ---------------------------------------------------------------- T5 + time oracle
def check_t5(d: AuditData, suspects, max_rows, seed, blocks=(1, 10, 60)) -> dict:
    if d.t is None:
        return {"skipped": "no capture-time column", "flag": "n/a"}
    rng = np.random.default_rng(seed)
    ok = np.flatnonzero(np.isfinite(d.t))
    idx = ok[cap_index(d.y[ok], max_rows, rng)]
    views = {"as released": d.X}
    if suspects:
        lo, hi = capture_window(d.t)
        views["epoch -> 0"] = zero_epoch(d.X, suspects, lo, hi)
    res = {}
    for vname, X in views.items():
        a, b = random_split(None, d.y, seed, idx)
        r = {"random": fit_score(X.iloc[a], d.y[a], X.iloc[b], d.y[b], seed)}
        for bm in blocks:
            a2, b2, nb = block_split(d.t, d.y, idx, bm, seed)
            r[f"blocked_{bm}min"] = (fit_score(X.iloc[a2], d.y[a2], X.iloc[b2], d.y[b2], seed) if a2 is not None
                                     else {"skipped": "no block assignment with both classes on both sides"})
            r[f"blocked_{bm}min"]["blocks"] = nb
        for bm in blocks:
            rb = r[f"blocked_{bm}min"]
            if "tpr_1pct" in rb and "tpr_1pct" in r["random"]:
                r[f"gap_{bm}min"] = {"auroc": round(r["random"]["auroc"] - rb["auroc"], 4),
                                     "tpr_1pct": round(r["random"]["tpr_1pct"] - rb["tpr_1pct"], 4)}
        res[vname] = r
    g = res["as released"].get("gap_10min", {}).get("tpr_1pct")
    res["flag"] = "n/a" if g is None else ("risk" if g >= THRESH["t5_gap"] else "low")
    return res


def time_oracle(d: AuditData, max_rows, seed, block_min=10, min_label=50) -> dict:
    if d.t is None:
        return {"skipped": "no capture-time column", "flag": "n/a"}
    rng = np.random.default_rng(seed)
    ok = np.flatnonzero(np.isfinite(d.t))
    idx = ok[cap_index(d.y[ok], max_rows, rng)]
    T = pd.DataFrame({"t_h": (d.t - np.nanmin(d.t)) / 3600, "hod": (d.t % DAY) / 3600})
    a, b = random_split(None, d.y, seed, idx)
    res = {"random_split": fit_score(T.iloc[a][["t_h"]], d.y[a], T.iloc[b][["t_h"]], d.y[b], seed),
           "hour_of_day_only": fit_score(T.iloc[a][["hod"]], d.y[a], T.iloc[b][["hod"]], d.y[b], seed)}
    a2, b2, _ = block_split(d.t, d.y, idx, block_min, seed)
    res[f"blocked_{block_min}min"] = (fit_score(T.iloc[a2][["t_h"]], d.y[a2], T.iloc[b2][["t_h"]], d.y[b2], seed)
                                      if a2 is not None else {"skipped": "no valid block assignment"})
    per = {}
    ben = np.flatnonzero((d.y == 0) & np.isfinite(d.t))
    for lab in d.label[d.y == 1].value_counts().index:
        li = np.flatnonzero((d.label.to_numpy() == lab) & np.isfinite(d.t))
        if len(li) < min_label:
            continue
        sel = np.concatenate([li[:: max(1, len(li) // 50_000)], ben[:: max(1, len(ben) // 100_000)]])
        yy = (d.y[sel] == 1).astype(int)
        aa, bb = train_test_split(np.arange(len(sel)), test_size=0.5, random_state=seed, stratify=yy)
        r = fit_score(T.iloc[sel[aa]][["t_h"]], yy[aa], T.iloc[sel[bb]][["t_h"]], yy[bb], seed)
        per[lab] = {"n": int(len(li)), **{k: r[k] for k in ("auroc", "tpr_1pct") if k in r}}
    res["per_label"] = per
    au = res["random_split"].get("auroc", 0)
    res["flag"] = "time separates" if au >= THRESH["oracle"] else "weak"
    return res


def run_all(d: AuditData, max_rows=400_000, seed=0, blocks=(1, 10, 60), log=print) -> dict:
    out, timing = {"info": d.info, "n_flows": int(len(d.y)), "n_attack": int(d.y.sum()),
                   "n_features": int(d.X.shape[1]), "thresholds": THRESH}, {}
    t0 = time.time()
    out["T1"] = check_t1(d); timing["T1"] = time.time() - t0; log("T1 done")
    t0 = time.time()
    out["T2"], suspects = check_t2(d, max_rows, seed); timing["T2"] = time.time() - t0; log("T2 done")
    t0 = time.time()
    out["T3"] = check_t3(d, suspects, seed); timing["T3"] = time.time() - t0; log("T3 done")
    t0 = time.time()
    out["T4"] = check_t4(d, max_rows, seed); timing["T4"] = time.time() - t0; log("T4 done")
    t0 = time.time()
    out["T5"] = check_t5(d, suspects, max_rows, seed, blocks); timing["T5"] = time.time() - t0; log("T5 done")
    t0 = time.time()
    out["oracle"] = time_oracle(d, max_rows, seed); timing["oracle"] = time.time() - t0; log("oracle done")
    out["timing_s"] = {k: round(v, 1) for k, v in timing.items()}
    return out
