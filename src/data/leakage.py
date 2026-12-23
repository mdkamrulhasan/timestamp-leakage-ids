"""Identify identity / leakage-prone columns (IPs, ports, flow ids, timestamps)."""
from __future__ import annotations

import re


def leakage_columns(columns, patterns: list[str]) -> list[str]:
    rx = [re.compile(p) for p in patterns]
    return [c for c in columns if any(r.search(c) for r in rx)]


def to_epoch_seconds(t):
    """Timestamp column (numeric or date strings, any pandas version) -> float Unix seconds (NaN if unparsable)."""
    import pandas as pd

    if pd.api.types.is_numeric_dtype(t):
        return pd.to_numeric(t, errors="coerce").astype(float)
    t = pd.to_datetime(t, errors="coerce", format="mixed")
    if t.dt.tz is not None:
        t = t.dt.tz_convert(None)
    return (t - pd.Timestamp("1970-01-01")).dt.total_seconds()


def time_predictability(df, features, time_col: str = "timestamp", n: int = 100_000, seed: int = 0) -> dict:
    """How well can the capture time of *benign* flows be predicted from the model features?

    Attack scenarios each ran in their own time window, so any feature that encodes capture time lets a
    model separate attacks by "when" instead of "what". Benign flows span the whole capture, so on them a
    good time predictor means the features carry time. R² near 1 = leak; near 0 = none. Some genuine drift
    (traffic mix changing over days) can give a modest R².
    """
    import numpy as np
    from sklearn.model_selection import train_test_split
    from sklearn.tree import DecisionTreeRegressor

    if time_col not in df.columns:
        return {"skipped": f"no {time_col!r} column"}
    t = to_epoch_seconds(df[time_col])
    ben = np.flatnonzero((df["is_attack"].to_numpy() == 0) & t.notna().to_numpy())
    rng = np.random.default_rng(seed)
    ben = np.sort(rng.choice(ben, min(n, len(ben)), replace=False))
    X = features.iloc[ben].to_numpy(np.float32)
    X = np.where(np.isnan(X), np.nanmedian(X, axis=0), X)
    y = (t.to_numpy()[ben] - t.to_numpy()[ben].min()) / 3600.0
    Xa, Xb, ya, yb = train_test_split(X, y, test_size=0.5, random_state=seed)
    m = DecisionTreeRegressor(max_depth=10, min_samples_leaf=20, random_state=seed).fit(Xa, ya)
    pred = m.predict(Xb)
    r2 = 1 - ((yb - pred) ** 2).sum() / ((yb - yb.mean()) ** 2).sum()
    top = np.argsort(-m.feature_importances_)[:5]
    return {"r2_benign_time": round(float(r2), 4), "mae_hours": round(float(np.abs(yb - pred).mean()), 2),
            "span_hours": round(float(y.max()), 1), "n": int(len(ben)),
            "top_features": {features.columns[i]: round(float(m.feature_importances_[i]), 3) for i in top}}
