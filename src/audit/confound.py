"""Schedule confounding after the timestamp fix.

Every audited release captured each attack in its own time window while benign traffic runs through the whole
capture. If benign traffic inside the attack windows differs from benign traffic outside them, a detector can
learn "attack period" instead of "attack behaviour", and this survives removing the epoch sentinel (T2). Three
checks, all on the FIXED features (epoch values in the T2 suspect columns set to 0, as in the paper's fix):

A  In-window classifier: benign inside vs. outside the attack windows, with controls
     (a) all other benign,
     (b) hour-of-day matched (same number of inside and outside flows per clock hour),
     (c) adjacent: outside flows within +/- `adjacent_min` of a window, hour matched,
     placebo: the same windows shifted to random times with no attack, scored like (b). The placebo is what
     ordinary drift of benign traffic gives at the same window lengths; (b) minus placebo is the part specific
     to the attack windows.
B  Per-window false-positive rate: detector trained on attack vs. benign (gradient boosting) and a benign-only
   Isolation Forest (never sees an attack label), threshold at 1% FPR on held-out benign validation flows; FPR on
   benign test flows inside vs. outside the windows (and outside at the same hours), ratio with a bootstrap CI,
   and the FPR of every window. Random split and 60-min time-blocked split.
C  Counterfactual retraining: same training attacks, benign training flows drawn only inside the windows (IN),
   only outside (OUT) or at random (MIX, the release's own proportion), equal benign counts; one shared test set
   (time-blocked split, so test windows are unseen). AUROC against inside and outside benign, TPR and FPR at a
   threshold set on shared benign validation flows.

Windows: 5-min bins with >= 2 sampled attack flows (as in T4); bins up to `merge_gap_bins` empty bins apart are
merged into one window, which is labelled by its majority attack class.
"""
from __future__ import annotations

import time

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import train_test_split

from src.audit.checks import (DAY, AuditData, _fmt_t, _model, block_split, cap_index, capture_window, check_t2,
                              fit_score, random_split, zero_epoch)


# ---------------------------------------------------------------- views and windows
def fixed_view(d: AuditData, seed: int = 0) -> tuple[pd.DataFrame, list[str]]:
    """Features with the T2 fix applied: epoch values in suspect columns -> 0. Unchanged if nothing is suspect."""
    _, suspects = check_t2(d, max_rows=0, seed=seed, strength=False)
    if not suspects or d.t is None:
        return d.X, suspects
    lo, hi = capture_window(d.t)
    return zero_epoch(d.X, suspects, lo, hi), suspects


def attack_windows(t: np.ndarray, y: np.ndarray, label: np.ndarray, bin_min: int = 5, min_flows: int = 2,
                   merge_gap_bins: int = 1) -> pd.DataFrame:
    ok = np.isfinite(t)
    t0 = np.nanmin(t)
    w = bin_min * 60
    att = ok & (y == 1)
    b = np.floor((t[att] - t0) / w).astype(np.int64)
    vc = pd.Series(b).value_counts()
    bins = np.sort(vc[vc >= min_flows].index.to_numpy())
    if not len(bins):
        return pd.DataFrame(columns=["start", "end", "n_attack", "label", "labels"])
    cut = np.flatnonzero(np.diff(bins) > merge_gap_bins + 1) + 1
    rows = []
    for g in np.split(bins, cut):
        s, e = t0 + g[0] * w, t0 + (g[-1] + 1) * w
        m = att & (t >= s) & (t < e)
        labs = pd.Series(label[m]).value_counts()
        rows.append({"start": s, "end": e, "n_attack": int(m.sum()), "label": str(labs.index[0]),
                     "labels": int(len(labs))})
    return pd.DataFrame(rows)


def window_index(t: np.ndarray, wins: pd.DataFrame) -> np.ndarray:
    """Index of the window each flow falls in, -1 outside (or no time)."""
    out = np.full(len(t), -1, np.int64)
    if not len(wins):
        return out
    s, e = wins["start"].to_numpy(), wins["end"].to_numpy()
    tt = np.where(np.isfinite(t), t, -np.inf)
    k = np.searchsorted(s, tt, side="right") - 1
    ok = (k >= 0) & (tt < e[np.clip(k, 0, None)])
    out[ok] = k[ok]
    return out


def dist_to_windows(t: np.ndarray, wins: pd.DataFrame) -> np.ndarray:
    d = np.full(len(t), np.inf)
    for s, e in zip(wins["start"], wins["end"]):
        d = np.minimum(d, np.maximum(0, np.maximum(s - t, t - e)))
    return np.where(np.isfinite(t), d, np.inf)


def hour_of_day(t):
    return ((t % DAY) // 3600).astype(int)


def hour_match(pos: np.ndarray, neg: np.ndarray, t: np.ndarray, rng) -> tuple[np.ndarray, np.ndarray]:
    """Per clock hour, equal numbers of positive and negative row indices."""
    hp, hn = hour_of_day(t[pos]), hour_of_day(t[neg])
    P, N = [], []
    for h in np.intersect1d(hp, hn):
        a, b = pos[hp == h], neg[hn == h]
        k = min(len(a), len(b))
        P.append(rng.choice(a, k, replace=False))
        N.append(rng.choice(b, k, replace=False))
    if not P:
        return np.array([], int), np.array([], int)
    return np.concatenate(P), np.concatenate(N)


def wilson(k, n, z=1.96):
    if n == 0:
        return (np.nan, np.nan)
    p = k / n
    c = (p + z * z / (2 * n)) / (1 + z * z / n)
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return (round(float(c - h), 5), round(float(c + h), 5))


# ---------------------------------------------------------------- A: in-window classifier
def _pair_score(X, pos, neg, max_rows, seed, rng) -> dict:
    """Classifier pos (=1) vs. neg (=0) on a random half split; both capped to max_rows // 2."""
    k = max_rows // 2
    pos = rng.choice(pos, min(k, len(pos)), replace=False)
    neg = rng.choice(neg, min(k, len(neg)), replace=False)
    if min(len(pos), len(neg)) < 200:
        return {"skipped": "fewer than 200 flows on one side"}
    idx = np.concatenate([pos, neg])
    yy = np.r_[np.ones(len(pos), int), np.zeros(len(neg), int)]
    a, b = train_test_split(np.arange(len(idx)), test_size=0.5, random_state=seed, stratify=yy)
    r = fit_score(X.iloc[idx[a]], yy[a], X.iloc[idx[b]], yy[b], seed)
    r["n_pos"], r["n_neg"] = int(len(pos)), int(len(neg))
    return r


def top_features(X, pos, neg, rng, n=50_000, k=5) -> dict:
    pos = rng.choice(pos, min(n, len(pos)), replace=False)
    neg = rng.choice(neg, min(n, len(neg)), replace=False)
    if min(len(pos), len(neg)) < 50:
        return {}
    yy = np.r_[np.ones(len(pos)), np.zeros(len(neg))]
    Z = X.iloc[np.concatenate([pos, neg])]
    out = {}
    for c in Z.columns:
        v = Z[c].to_numpy(float)
        v = np.where(np.isfinite(v), v, np.nanmedian(v) if np.isfinite(v).any() else 0)
        if np.ptp(v) > 0:
            out[c] = roc_auc_score(yy, v)
    s = pd.Series(out)
    s = s.reindex((s - 0.5).abs().sort_values(ascending=False).index[:k])
    return {c: round(float(v), 3) for c, v in s.items()}


def placebo_windows(t, ben, wins, rng, pad=300.0, tries=300):
    """Each real window moved by a random offset to a stretch with no real (or other placebo) window."""
    lo, hi = np.nanmin(t), np.nanmax(t)
    busy = [(s - pad, e + pad) for s, e in zip(wins["start"], wins["end"])]
    tb = np.sort(t[ben])
    placed = []
    for s, e in zip(wins["start"], wins["end"]):
        L = e - s
        for _ in range(tries):
            ns = rng.uniform(lo, max(lo, hi - L))
            ne = ns + L
            if any(ns < b and ne > a for a, b in busy):
                continue
            i, j = np.searchsorted(tb, [ns, ne])
            if j > i:                                  # holds benign traffic
                placed.append((ns, ne))
                busy.append((ns - pad, ne + pad))
                break
    return pd.DataFrame(placed, columns=["start", "end"]).sort_values("start") if placed else None


def check_a(X, d: AuditData, wins, inw, seeds, max_rows, adjacent_min=60, n_placebo=3) -> dict:
    t = d.t
    ben = (d.y == 0) & np.isfinite(t)
    pos, neg = np.flatnonzero(ben & inw), np.flatnonzero(ben & ~inw)
    res = {"benign_in_windows": round(float(inw[ben].mean()), 4), "n_benign_in": int(len(pos)),
           "n_benign_out": int(len(neg))}
    if min(len(pos), len(neg)) < 200:
        res["skipped"] = "fewer than 200 benign flows inside or outside attack windows"
        return res
    near = np.flatnonzero(ben & ~inw & (dist_to_windows(t, wins) <= adjacent_min * 60))
    runs = {"a_all": [], "b_hour_matched": [], "c_adjacent_hour_matched": [], "placebo_hour_matched": []}
    for sd in seeds:
        rng = np.random.default_rng(sd)
        runs["a_all"].append(_pair_score(X, pos, neg, max_rows, sd, rng))
        p, n = hour_match(pos, neg, t, rng)
        runs["b_hour_matched"].append(_pair_score(X, p, n, max_rows, sd, rng))
        p, n = hour_match(pos, near, t, rng)
        runs["c_adjacent_hour_matched"].append(_pair_score(X, p, n, max_rows, sd, rng))
        for k in range(n_placebo):
            pw = placebo_windows(t, ben, wins, np.random.default_rng(1000 * sd + k))
            if pw is None:
                runs["placebo_hour_matched"].append({"skipped": "no room for placebo windows"})
                continue
            pin = (window_index(t, pw) >= 0) & ben & ~inw
            pp, pn = hour_match(np.flatnonzero(pin), np.flatnonzero(ben & ~inw & ~pin), t, rng)
            r = _pair_score(X, pp, pn, max_rows, sd, rng)
            r["placebo_windows"] = int(len(pw))
            runs["placebo_hour_matched"].append(r)
    for k, rs in runs.items():
        au = [r["auroc"] for r in rs if "auroc" in r]
        res[k] = {"auroc_mean": round(float(np.mean(au)), 4) if au else None,
                  "auroc_min": round(float(np.min(au)), 4) if au else None,
                  "auroc_max": round(float(np.max(au)), 4) if au else None,
                  "runs": len(au), "n_pos": rs[0].get("n_pos"), "n_neg": rs[0].get("n_neg")}
        sk = [r["skipped"] for r in rs if "skipped" in r]
        if sk:
            res[k]["skipped"] = f"{len(sk)} of {len(rs)}: {sk[0]}"
    b, pl = res["b_hour_matched"]["auroc_mean"], res["placebo_hour_matched"]["auroc_mean"]
    res["specific_to_windows"] = round(b - pl, 4) if b is not None and pl is not None else None
    rng = np.random.default_rng(seeds[0])
    p, n = hour_match(pos, neg, t, rng)
    res["top_features_hour_matched"] = top_features(X, p, n, rng)
    return res


# ---------------------------------------------------------------- B: per-window FPR
def _split(d, idx, how, seed):
    if how == "random":
        return random_split(None, d.y, seed, idx)
    a, b, _ = block_split(d.t, d.y, idx, int(how.removeprefix("blocked").removesuffix("min")), seed)
    return a, b


def _fit_models(X, y, fit, seed):
    m = _model(seed).fit(np.asarray(X.iloc[fit], np.float32), y[fit])
    fb = fit[y[fit] == 0]
    rng = np.random.default_rng(seed)
    fb = rng.choice(fb, min(200_000, len(fb)), replace=False)
    Xi = np.nan_to_num(np.asarray(X.iloc[fb], np.float32), nan=0.0, posinf=0.0, neginf=0.0)
    iso = IsolationForest(n_estimators=200, random_state=seed, n_jobs=-1).fit(Xi)
    return {"gbdt": lambda Z: m.predict_proba(np.asarray(Z, np.float32))[:, 1],
            "iforest_benign_only": lambda Z: -iso.score_samples(np.nan_to_num(np.asarray(Z, np.float32), nan=0.0,
                                                                              posinf=0.0, neginf=0.0))}


def check_b(X, d: AuditData, wins, widx, seeds, max_rows, fpr=0.01, splits=("random", "blocked60min"),
            n_boot=500) -> dict:
    t, y = d.t, d.y
    ok = np.flatnonzero(np.isfinite(t))
    inw = widx >= 0
    win_hours = np.unique(hour_of_day(t[(y == 0) & inw & np.isfinite(t)]))
    res = {}
    for how in splits:
        agg, per_win = [], {}
        for sd in seeds:
            rng = np.random.default_rng(sd)
            idx = ok[cap_index(y[ok], max_rows, rng)]
            tr, te = _split(d, idx, how, sd)
            if tr is None or min(y[tr].sum(), (1 - y[tr]).sum()) < 20:
                continue
            fit, val = train_test_split(tr, test_size=0.2, random_state=sd, stratify=y[tr])
            vb = val[y[val] == 0]
            tb = te[y[te] == 0]
            ta = te[y[te] == 1]
            if len(vb) < 200 or len(tb) < 200:
                continue
            for name, score in _fit_models(X, y, fit, sd).items():
                thr = np.quantile(score(X.iloc[vb]), 1 - fpr)
                fl = score(X.iloc[tb]) > thr
                fa = score(X.iloc[ta]) > thr if len(ta) else np.array([], bool)
                ib, hb = inw[tb], np.isin(hour_of_day(t[tb]), win_hours)
                o_, i_, h_ = fl[~ib], fl[ib], fl[~ib & hb]
                boots = []
                for _ in range(n_boot):
                    oi, ii = rng.integers(0, len(o_), len(o_)), rng.integers(0, len(i_), len(i_)) if len(i_) else []
                    if len(i_) and o_[oi].mean() > 0:
                        boots.append(i_[ii].mean() / o_[oi].mean())
                agg.append({"model": name, "seed": sd, "fpr_val": fpr, "fpr_out": o_.mean(),
                            "fpr_in": i_.mean() if len(i_) else np.nan,
                            "fpr_out_same_hours": h_.mean() if len(h_) else np.nan,
                            "ratio": (i_.mean() / o_.mean()) if len(i_) and o_.mean() > 0 else np.nan,
                            "ratio_lo": np.quantile(boots, 0.025) if boots else np.nan,
                            "ratio_hi": np.quantile(boots, 0.975) if boots else np.nan,
                            "tpr": fa.mean() if len(fa) else np.nan,
                            "n_test_benign_in": int(ib.sum()), "n_test_benign_out": int((~ib).sum())})
                wt = widx[tb]
                for w in np.unique(wt[wt >= 0]):
                    c = per_win.setdefault((name, int(w)), [0, 0])
                    c[0] += int(fl[wt == w].sum())
                    c[1] += int((wt == w).sum())
        if not agg:
            res[how] = {"skipped": "no usable split"}
            continue
        A = pd.DataFrame(agg)
        summ = A.groupby("model").agg({k: "mean" for k in A.columns if k not in ("model", "seed")}).round(5)
        rows = []
        for (name, w), (k, n) in sorted(per_win.items()):
            lo, hi = wilson(k, n)
            r = wins.iloc[w]
            rows.append({"model": name, "window": w, "start": _fmt_t(r.start), "end": _fmt_t(r.end),
                         "label": r.label, "n_benign_test": n, "fpr": round(k / n, 5) if n else None,
                         "ci_lo": lo, "ci_hi": hi})
        res[how] = {"summary": summ.reset_index().to_dict("records"), "per_seed": A.round(5).to_dict("records"),
                    "per_window": rows, "seeds": int(A["seed"].nunique())}
    return res


# ---------------------------------------------------------------- C: counterfactual retraining
def check_c(X, d: AuditData, inw, seeds, max_rows, fpr=0.01, splits=("blocked60min", "random")) -> dict:
    t, y = d.t, d.y
    ok = np.flatnonzero(np.isfinite(t))
    res = {}
    for how in splits:
        runs = []
        for sd in seeds:
            rng = np.random.default_rng(sd)
            idx = ok[cap_index(y[ok], 2 * max_rows, rng)]
            tr, te = _split(d, idx, how, sd)
            if tr is None or y[tr].sum() < 20:
                continue
            trb = tr[y[tr] == 0]
            val = rng.choice(trb, max(1, len(trb) // 5), replace=False)       # shared benign validation
            trb = np.setdiff1d(trb, val)
            ta = tr[y[tr] == 1]
            ta = rng.choice(ta, min(len(ta), max_rows // 2), replace=False)
            pin, pout = trb[inw[trb]], trb[~inw[trb]]
            nb = min(len(pin), len(pout), max_rows // 2)
            teb, tea = te[y[te] == 0], te[y[te] == 1]
            if nb < 200 or len(tea) < 20 or min(inw[teb].sum(), (~inw[teb]).sum()) < 100:
                continue
            arms = {"IN": rng.choice(pin, nb, replace=False), "OUT": rng.choice(pout, nb, replace=False),
                    "MIX": rng.choice(trb, nb, replace=False)}
            for arm, b in arms.items():
                fit = np.concatenate([ta, b])
                m = _model(sd).fit(np.asarray(X.iloc[fit], np.float32), y[fit])
                sc = lambda ii: m.predict_proba(np.asarray(X.iloc[ii], np.float32))[:, 1]   # noqa: E731
                thr = np.quantile(sc(val), 1 - fpr)
                sa, sb = sc(tea), sc(teb)
                bi = inw[teb]
                yy = np.r_[np.ones(len(sa)), np.zeros(len(sb))]
                runs.append({"arm": arm, "seed": sd, "n_benign_train": int(nb), "n_attack_train": int(len(ta)),
                             "auroc_all": roc_auc_score(yy, np.r_[sa, sb]),
                             "auroc_vs_in": roc_auc_score(np.r_[np.ones(len(sa)), np.zeros(bi.sum())], np.r_[sa, sb[bi]]),
                             "auroc_vs_out": roc_auc_score(np.r_[np.ones(len(sa)), np.zeros((~bi).sum())], np.r_[sa, sb[~bi]]),
                             "tpr_at_val_thr": float((sa > thr).mean()),
                             "fpr_in": float((sb[bi] > thr).mean()), "fpr_out": float((sb[~bi] > thr).mean()),
                             "n_test_benign_in": int(bi.sum()), "n_test_benign_out": int((~bi).sum()),
                             "n_test_attack": int(len(sa))})
        if not runs:
            res[how] = {"skipped": "too few benign flows inside or outside the windows on one side of the split"}
            continue
        R = pd.DataFrame(runs)
        num = [c for c in R.columns if c not in ("arm", "seed")]
        mean = R.groupby("arm")[num].mean().round(4)
        sd_ = R.groupby("arm")[["auroc_all", "tpr_at_val_thr", "fpr_in", "fpr_out"]].std().round(4).add_suffix("_sd")
        res[how] = {"summary": mean.join(sd_).reset_index().to_dict("records"), "seeds": int(R["seed"].nunique())}
    return res


# ---------------------------------------------------------------- driver
def run_confound(d: AuditData, seeds=(0, 1, 2), max_rows=200_000, checks="abc", log=print,
                 n_placebo=3, merge_gap_bins=1) -> dict:
    if d.t is None:
        return {"skipped": "no capture-time column"}
    timing = {}
    t0 = time.time()
    Xf, suspects = fixed_view(d, seed=seeds[0])
    wins = attack_windows(d.t, d.y, d.label.to_numpy(), merge_gap_bins=merge_gap_bins)
    widx = window_index(d.t, wins)
    inw = widx >= 0
    timing["prep"] = time.time() - t0
    ben = (d.y == 0) & np.isfinite(d.t)
    out = {"n_flows": int(len(d.y)), "n_attack": int(d.y.sum()), "n_features": int(d.X.shape[1]),
           "suspects_zeroed": suspects, "view": "fixed (epoch -> 0 in T2 suspect columns)" if suspects else
           "as released (no T2 suspect columns)",
           "windows": [{"start": _fmt_t(r.start), "end": _fmt_t(r.end), "min": round((r.end - r.start) / 60),
                        "n_attack": r.n_attack, "label": r.label, "labels": r.labels,
                        "n_benign": int((ben & (widx == i)).sum())} for i, r in enumerate(wins.itertuples())],
           "n_windows": int(len(wins)), "benign_in_windows": round(float(inw[ben].mean()), 4) if ben.any() else None,
           "seeds": list(seeds), "max_rows": max_rows}
    log(f"{len(wins)} attack windows; {out['benign_in_windows']:.1%} of benign inside; "
        f"{len(suspects)} suspect columns zeroed")
    if "a" in checks:
        t0 = time.time()
        out["A_fixed"] = check_a(Xf, d, wins, inw, seeds, max_rows, n_placebo=n_placebo)
        if suspects:   # for comparison with T4 (as released) in the audit matrix
            out["A_as_released"] = check_a(d.X, d, wins, inw, seeds[:1], max_rows, n_placebo=1)
        timing["A"] = time.time() - t0
        log(f"A done ({timing['A']:.0f} s)")
    if "b" in checks:
        t0 = time.time()
        out["B"] = check_b(Xf, d, wins, widx, seeds, max_rows)
        timing["B"] = time.time() - t0
        log(f"B done ({timing['B']:.0f} s)")
    if "c" in checks:
        t0 = time.time()
        out["C"] = check_c(Xf, d, inw, seeds, max_rows)
        timing["C"] = time.time() - t0
        log(f"C done ({timing['C']:.0f} s)")
    out["timing_s"] = {k: round(v, 1) for k, v in timing.items()}
    return out
