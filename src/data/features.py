"""Feature cache: one float32 matrix (NaNs kept) plus per-row metadata, aligned with split indices."""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

from .load import numeric_features

META = ["label", "coarse_label", "is_attack", "family", "source_file"]


def save_feature_cache(df: pd.DataFrame, leak_cols: list[str], out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    X = numeric_features(df, exclude=leak_cols + META, fill=False)
    np.save(out / "X.npy", X.to_numpy(np.float32))
    np.save(out / "is_attack.npy", df["is_attack"].to_numpy(np.int8))
    np.save(out / "label.npy", df["label"].to_numpy(str))
    np.save(out / "family.npy", df["family"].to_numpy(str))
    (out / "columns.json").write_text(json.dumps(list(X.columns)))
    return out


class IatFixView:
    """Read-only view of a cached matrix with the timestamp leak repaired on access (leak-grid "fixed" copy).

    The fixed copy of a dataset is the leaky X.npy plus `fix.json`, so the large matrix is stored once.
    Rows are fixed when they are indexed (X[idx]), which keeps memory at the size of the rows asked for.
    In `cols`: values inside [lo, hi] Unix seconds (also in ms/us/ns) -> `fill`; other values > `max_plausible`
    -> NaN. Same rule as src.data.load.fix_epoch_iat (iat_fix), with the dataset's capture window.
    """

    UNITS = (1.0, 1e3, 1e6, 1e9)

    def __init__(self, X, fix: dict):
        self.X, self.fix = X, fix
        self.cols = np.asarray(fix["cols"], dtype=np.int64)
        self.shape, self.dtype = X.shape, X.dtype

    def __len__(self):
        return len(self.X)

    def apply(self, A: np.ndarray) -> np.ndarray:
        A = np.array(A, dtype=np.float32, copy=True)
        lo, hi = float(self.fix["lo"]), float(self.fix["hi"])
        sub = A[..., self.cols]
        m = np.zeros(sub.shape, bool)
        for k in self.UNITS:
            m |= (sub >= lo * k) & (sub <= hi * k)
        sub[m] = float(self.fix.get("fill", 0.0))
        sub[sub > float(self.fix.get("max_plausible", 1e6))] = np.nan
        A[..., self.cols] = sub
        return A

    def __getitem__(self, idx):
        if isinstance(idx, tuple):           # X[rows, cols]: fix whole rows first, then pick the columns
            return self.apply(self.X[idx[0]])[(slice(None),) + idx[1:]]
        return self.apply(self.X[idx])

    def __array__(self, dtype=None, copy=None):
        out = np.concatenate([self.apply(self.X[i:i + 500_000]) for i in range(0, len(self.X), 500_000)])
        return out if dtype is None else out.astype(dtype)


def load_feature_cache(path: Path) -> dict:
    """`X` is a memory map; with a `fix.json` next to it (leak-grid fixed copy) it is an IatFixView of that map."""
    path = Path(path)
    X = np.load(path / "X.npy", mmap_mode="r")
    if (path / "fix.json").exists():
        X = IatFixView(X, json.loads((path / "fix.json").read_text()))
    return {"X": X,
            "is_attack": np.load(path / "is_attack.npy"),
            "label": np.load(path / "label.npy"),
            "family": np.load(path / "family.npy"),
            "columns": json.loads((path / "columns.json").read_text())}
