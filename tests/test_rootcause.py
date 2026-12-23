"""the single-packet rule in scripts/rootcause_check.py, on synthetic NTLFlowLyzer-shaped rows."""
import importlib.util
from pathlib import Path

import numpy as np
import pandas as pd

spec = importlib.util.spec_from_file_location("rootcause_check", Path(__file__).resolve().parents[1] / "scripts" / "rootcause_check.py")
rc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rc)

STATS = ["mean", "max", "min", "total", "median", "mode", "std", "variance", "skewness", "cov"]


def make(n=2000, leak=True, seed=0):
    """Flows like the stock tool writes them: a direction with one packet gets its epoch time in 6 IAT stats."""
    rng = np.random.default_rng(seed)
    t = 1499439600 + rng.uniform(0, 8 * 3600, n)                     # UTC seconds
    fwd = rng.choice([1, 2, 5], n, p=[0.4, 0.3, 0.3])
    bwd = rng.choice([0, 1, 3], n, p=[0.3, 0.3, 0.4])
    d = {"timestamp": pd.to_datetime(t - 4 * 3600, unit="s").astype(str),   # Toronto local (EDT) like BCCC
         "packets_count": fwd + bwd, "fwd_packets_count": fwd, "bwd_packets_count": bwd}
    for pre, cnt in (("packets", fwd + bwd), ("fwd_packets", fwd), ("bwd_packets", bwd)):
        for s in STATS:
            v = rng.exponential(0.1, n)
            if leak and s in STATS[:6]:
                v = np.where(cnt == 1, t, v)
            else:
                v = np.where(cnt <= 1, 0.0, v)
            d[f"{pre}_IAT_{s}"] = v
    return pd.DataFrame(d)


def norm(df):
    df.columns = [rc.normalize_name(c) for c in df.columns]
    return df


def test_stock_rule_holds_exactly():
    r = rc.analyse("stock", norm(make()))
    for g in ("total", "fwd", "bwd"):
        assert r["groups"][g]["agreement"] == 1.0
        assert r["groups"][g]["stats_epoch_when_single"] == sorted(STATS[:6])
    assert r["flow_level_agreement"] == 1.0
    assert r["flows_on_diagonal"] == r["flows_with_epoch_value"] > 0.3
    assert r["clock_offset_h"] == [4.0]


def test_patched_has_no_epoch():
    r = rc.analyse("patched", norm(make(leak=False)))
    assert r["flows_with_epoch_value"] == 0.0
    assert all(g["single_and_epoch"] == 0 for g in r["groups"].values())
