"""Synthetic flow CSVs with known leaks, for testing the audit ."""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

T0 = 1_499_068_800.0  # 2017-07-03 08:00 UTC


def make(n_benign=30_000, leaks=True, seed=0) -> pd.DataFrame:
    """Benign flows over 3 days x 9 h; three attacks, each in its own 40-minute window.
    leaks=True adds: T2 sentinel (IAT = absolute packet time when a flow has one fwd packet, 60% of flows),
    T3 flow index column; drift in a benign feature over the capture gives T4."""
    rng = np.random.default_rng(seed)
    day = rng.integers(0, 3, n_benign)
    tb = T0 + day * 86400 + rng.uniform(0, 9 * 3600, n_benign)
    att = []
    for k, (lab, d, h, n) in enumerate([("dos_hulk", 0, 2, 3000), ("port_scan", 1, 5, 2500), ("ssh_patator", 2, 1, 1500)]):
        start = T0 + d * 86400 + h * 3600
        att.append(pd.DataFrame({"t": rng.uniform(start, start + 2400, n), "label": lab, "k": k + 1}))
    df = pd.concat([pd.DataFrame({"t": tb, "label": "BENIGN", "k": 0}), *att], ignore_index=True)
    n = len(df)
    df["packets_count"] = rng.poisson(5 + 3 * df["k"], n) + 1
    df["duration"] = rng.exponential(1 + df["k"], n)
    # benign service mix drifts over the capture (T4)
    df["fwd_init_win_bytes"] = rng.normal(1000 + (df["t"] - T0) / 3600, 50, n)
    iat = rng.exponential(0.05, n)
    if leaks:
        single = rng.random(n) < 0.6
        iat = np.where(single, df["t"] + rng.uniform(0, 1, n), iat)
    df["fwd_packets_iat_mean"] = iat
    if leaks:
        df = df.sort_values("t").reset_index(drop=True)
        df["flow_index"] = np.arange(n, dtype=float)
    df["src_ip"] = "10.0.0." + pd.Series(rng.integers(1, 250, n)).astype(str)
    df["timestamp"] = pd.to_datetime(df["t"], unit="s").dt.strftime("%Y-%m-%d %H:%M:%S.%f")
    return df.drop(columns=["t", "k"]).sample(frac=1, random_state=seed).reset_index(drop=True)


def write(dirpath: Path, leaks=True, n_files=2, seed=0) -> Path:
    dirpath.mkdir(parents=True, exist_ok=True)
    df = make(leaks=leaks, seed=seed)
    for i, idx in enumerate(np.array_split(np.arange(len(df)), n_files)):
        df.iloc[idx].to_csv(dirpath / f"part{i}.csv", index=False)
    return dirpath
