"""Read flow CSVs into one DataFrame with normalized columns and a canonical label."""
from __future__ import annotations

import re
from pathlib import Path

import numpy as np
import pandas as pd


def normalize_name(name: str) -> str:
    name = re.sub(r"[^0-9a-zA-Z]+", "_", str(name).strip()).strip("_")
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return name.lower()


def find_files(data_dir: Path, pattern: str) -> list[Path]:
    """`data_dir` may be a directory (searched with `pattern`) or a single CSV file."""
    if Path(data_dir).is_file():
        return [Path(data_dir)]
    files = sorted(Path(data_dir).glob(pattern))
    if not files:
        raise FileNotFoundError(f"No files matching {pattern!r} under {data_dir}")
    return files


def _read_one(f: Path, nrows, usecols, sample_frac, seed, chunksize=100_000) -> pd.DataFrame:
    """Read a CSV in chunks, downcasting floats to float32 and optionally sampling rows,
    so the 1.2 GB BCCC file fits in a few GB of RAM."""
    parts = []
    for i, ch in enumerate(pd.read_csv(f, nrows=nrows, usecols=usecols, low_memory=False, chunksize=chunksize)):
        if sample_frac is not None and sample_frac < 1:
            ch = ch.sample(frac=sample_frac, random_state=seed + i)
        fl = ch.select_dtypes(include=["float64"]).columns
        ch[fl] = ch[fl].astype(np.float32)
        parts.append(ch)
    return pd.concat(parts, ignore_index=True)


def read_flows(cfg: dict, nrows: int | None = None, usecols=None,
               sample_frac: float | None = None, seed: int = 0) -> pd.DataFrame:
    """Concatenate all CSVs; adds `source_file`, `label` (canonical, lower-case) and `is_attack`."""
    frames = []
    for f in find_files(cfg["data_dir"], cfg.get("file_glob", "**/*.csv")):
        df = _read_one(f, nrows, usecols, sample_frac, seed)
        df.columns = [normalize_name(c) for c in df.columns]
        df["source_file"] = f.name
        frames.append(df)
    df = pd.concat(frames, ignore_index=True)

    label_col = next((c for c in cfg["label_col_candidates"] if c in df.columns), None)
    if label_col is None:
        raise KeyError(f"No label column among {cfg['label_col_candidates']}; columns: {list(df.columns)[:30]}...")
    lab = df[label_col].astype(str).str.strip().str.lower()
    binary_col = cfg.get("binary_col")
    if binary_col and binary_col in df.columns and binary_col != label_col:
        df["coarse_label"] = df[binary_col].astype(str).str.strip().str.lower()
        if binary_col == "label":
            df = df.drop(columns=["label"])
    if label_col != "label":
        df = df.drop(columns=[label_col])
    df["label"] = lab

    drop_vals = [v.lower() for v in cfg.get("drop_label_values", [])]
    if drop_vals:
        df = df[~df["label"].isin(drop_vals)].reset_index(drop=True)
        # merged files can repeat the header row, which makes every column object-typed
        obj = [c for c in df.columns if df[c].dtype == object and c not in ("label", "coarse_label", "source_file")]
        sentinels = [v.lower() for v in cfg.get("nan_strings", [])]
        conv_cols = {}
        for c in obj:
            raw = df[c]
            is_sentinel = raw.astype(str).str.strip().str.lower().isin(sentinels)
            conv = pd.to_numeric(raw.where(~is_sentinel), errors="coerce")
            # numeric column if every non-empty, non-sentinel value parsed
            if (conv.notna() | raw.isna() | is_sentinel).all():
                conv_cols[c] = conv.astype(np.float32)
        if conv_cols:
            df = df.drop(columns=list(conv_cols)).join(pd.DataFrame(conv_cols, index=df.index))

    if cfg.get("iat_fix"):
        df = fix_epoch_iat(df, cfg["iat_fix"])

    benign = tuple(v.lower() for v in cfg.get("benign_values", ["benign"]))
    df["is_attack"] = (~df["label"].str.startswith(benign)).astype(np.int8)
    fam = {lab: f for f, labs in (cfg.get("families") or {}).items() for lab in labs}
    df["family"] = np.where(df["is_attack"] == 1, df["label"].map(fam).fillna(df["label"]), "benign")
    return df.copy()


EPOCH_RANGE = (1.5e9, 1.9e9)


def epoch_like_share(df: pd.DataFrame, lo: float = EPOCH_RANGE[0], hi: float = EPOCH_RANGE[1]) -> pd.Series:
    """Share of rows per numeric column whose value looks like a Unix timestamp (seconds)."""
    num = df.select_dtypes(include=[np.number])
    share = {c: float(((num[c] > lo) & (num[c] < hi)).mean()) for c in num.columns}
    return pd.Series(share).sort_values(ascending=False)


def fix_epoch_iat(df: pd.DataFrame, fix: dict) -> pd.DataFrame:
    """Replace absolute timestamps written into inter-arrival-time columns (see `iat_fix` in the config)."""
    # float(): PyYAML reads "1.5e9" (no exponent sign) as a string
    lo, hi = (float(x) for x in fix.get("epoch_range", EPOCH_RANGE))
    fill, cap = float(fix.get("epoch_fill", 0.0)), float(fix.get("max_plausible", 1.0e6))
    cols = [c for c in df.select_dtypes(include=[np.number]).columns if re.search(fix["columns"], c)]
    n_epoch = n_bad = 0
    for c in cols:
        v = df[c]
        epoch = (v > lo) & (v < hi)
        bad = (v > cap) & ~epoch
        n_epoch += int(epoch.sum())
        n_bad += int(bad.sum())
        df[c] = v.mask(epoch, fill).mask(bad, np.nan)
    print(f"iat_fix: {len(cols)} IAT columns, {n_epoch:,} epoch values set to {fill}, "
          f"{n_bad:,} other values > {cap:g} s set to NaN")
    return df


def numeric_features(df: pd.DataFrame, exclude: list[str], fill: bool = True) -> pd.DataFrame:
    """Numeric feature matrix with inf -> NaN (-> median if `fill`), constant columns removed.
    For model training use fill=False and impute with *training-fold* medians."""
    X = df.drop(columns=[c for c in exclude if c in df.columns]).select_dtypes(include=[np.number])
    X = X.replace([np.inf, -np.inf], np.nan)
    if fill:
        X = X.fillna(X.median(numeric_only=True))
    const = [c for c in X.columns if X[c].nunique(dropna=False) <= 1]
    return X.drop(columns=const).astype(np.float32)
