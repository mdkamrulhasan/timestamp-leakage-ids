"""Split builders. Splits are stored as row indices so every model sees identical data.

- random: stratified train/val/test over all classes.
- group holdout (zero-day): for each attack group g, train/val contain benign + all other
  attack groups; test contains a held-out benign slice + every flow of group g + a test
  slice of the known groups (so known-vs-unknown can both be scored).
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split


def safe_strat(v: np.ndarray) -> np.ndarray:
    """Stratification labels that train_test_split accepts: classes with a single member are pooled into one
    "__rare__" class (or, if that leaves one member, into the most common class). Splits of data without such
    classes are unchanged. Needed e.g. for IoT-Bot-2024's later-capture fold, where one Gafgyt flow without a
    usable timestamp stays among the known attacks."""
    v = np.asarray(v).astype(object)
    vals, cnt = np.unique(v, return_counts=True)
    single = vals[cnt == 1]
    if not len(single):
        return v
    v = v.copy()
    m = np.isin(v, single)
    v[m] = "__rare__" if m.sum() > 1 else vals[np.argmax(cnt)]
    return v


def random_split(df: pd.DataFrame, seed: int, test_frac: float, val_frac: float) -> dict:
    idx = np.arange(len(df))
    strat = df["label"].values
    tr, te = train_test_split(idx, test_size=test_frac, random_state=seed, stratify=safe_strat(strat))
    tr, va = train_test_split(tr, test_size=val_frac / (1 - test_frac), random_state=seed,
                              stratify=safe_strat(strat[tr]))
    return {"train": tr, "val": va, "test": te}


def group_holdout_splits(df: pd.DataFrame, group_col: str, seed: int, test_frac: float,
                         val_frac: float, benign_test_frac: float) -> dict[str, dict]:
    rng = np.random.default_rng(seed)
    benign_idx = np.flatnonzero(df["is_attack"].values == 0)
    rng.shuffle(benign_idx)
    n_bt = int(len(benign_idx) * benign_test_frac)
    benign_test, benign_rest = benign_idx[:n_bt], benign_idx[n_bt:]

    attack = df["is_attack"].values == 1
    groups = sorted(df.loc[attack, group_col].unique())
    out = {}
    for g in groups:
        held = np.flatnonzero(attack & (df[group_col].values == g))
        known = np.flatnonzero(attack & (df[group_col].values != g))
        known_tr, known_te = train_test_split(known, test_size=test_frac, random_state=seed,
                                              stratify=safe_strat(df[group_col].values[known]))
        pool = np.concatenate([benign_rest, known_tr])
        tr, va = train_test_split(pool, test_size=val_frac, random_state=seed,
                                  stratify=safe_strat(df["label"].values[pool]))
        out[str(g)] = {"train": tr, "val": va,
                       "test": np.concatenate([benign_test, known_te, held]),
                       "test_unseen": held}
    return out


def save_split(split: dict, out_dir: Path, meta: dict) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for k, v in split.items():
        np.save(out_dir / f"{k}.npy", np.sort(v).astype(np.int64))
    meta = {**meta, "sizes": {k: int(len(v)) for k, v in split.items()}}
    (out_dir / "meta.json").write_text(json.dumps(meta, indent=2))
