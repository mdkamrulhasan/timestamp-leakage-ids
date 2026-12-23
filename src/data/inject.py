"""Controlled sentinel injection (injection study).

NTLFlowLyzer writes a packet's absolute time (Unix seconds) into the IAT min/max/mean/median/mode/total
columns when a direction has one packet. Here that sentinel is written on purpose into a chosen share p of
the flows of the *fixed* data, so the effect of the leak can be measured as a function of how common it is.

Two modes:
- synthetic: the flow's own capture time (CSV timestamp column) goes into all 18 sentinel columns of the
  chosen flows. Chosen flows are a uniform random share p of all flows, independent of the label, so any gain
  comes from *when* a flow was captured, not from which class tends to carry the sentinel. p can be 0..1.
- replay: the chosen flows get back exactly the values the released (leaky) data has in the sentinel
  columns. Only flows that carry the sentinel in the release can be chosen, so p is capped at that share
  (69% on Cloud-DDoS-2024), and the class mix follows the release (most attack flows carry it).

Flows are chosen by a fixed random order per seed, so the flows injected at a small p are a subset of those at
a larger p (nested design: curves are monotone in the draw, not re-sampled at each point).
"""
from __future__ import annotations

import re

import numpy as np

# The 18 columns the audit flags on Cloud-DDoS-2024 (packets_/packet_ prefixes are both used by the tool).
SENTINEL_RX = r"^(fwd_|bwd_)?packets?_iat_(mean|max|min|total|median|mode)$"
EPOCH_LO, EPOCH_HI = 1.5e9, 1.9e9


def sentinel_columns(columns: list[str], rx: str = SENTINEL_RX) -> np.ndarray:
    idx = np.array([i for i, c in enumerate(columns) if re.search(rx, c)], dtype=int)
    if not len(idx):
        raise ValueError(f"no sentinel columns match {rx!r}")
    return idx


def eligible_rows(X_leaky, cols: np.ndarray, chunk: int = 100_000) -> np.ndarray:
    """Rows of the released data that carry an epoch value in any sentinel column."""
    out = np.zeros(len(X_leaky), bool)
    for i in range(0, len(X_leaky), chunk):
        V = np.asarray(X_leaky[i:i + chunk][:, cols], dtype=np.float64)
        out[i:i + chunk] = ((V > EPOCH_LO) & (V < EPOCH_HI)).any(axis=1)
    return out


def injection_mask(n: int, rate: float, seed: int, eligible: np.ndarray | None = None) -> np.ndarray:
    """Boolean mask of the flows to inject: the first round(rate*n) flows of a seeded random order
    (restricted to `eligible` rows if given; then capped at their number)."""
    pool = np.arange(n) if eligible is None else np.flatnonzero(eligible)
    order = np.random.default_rng(10_000 + seed).permutation(pool)
    k = min(int(round(rate * n)), len(order))
    mask = np.zeros(n, bool)
    mask[order[:k]] = True
    return mask


def inject(X_rows: np.ndarray, rows: np.ndarray, mask: np.ndarray, cols: np.ndarray, *, mode: str,
           ts: np.ndarray | None = None, X_leaky=None, leaky_cols: np.ndarray | None = None) -> int:
    """Write the sentinel in place into X_rows (= X[rows], a copy) for the rows selected by mask[rows].
    Returns the number of rows changed."""
    hit = mask[rows]
    if not hit.any():
        return 0
    r = np.flatnonzero(hit)
    if mode == "synthetic":
        t = ts[rows[r]]
        ok = np.isfinite(t)               # flows without a parsable timestamp stay as they are
        r, t = r[ok], t[ok]
        X_rows[np.ix_(r, cols)] = t[:, None].astype(X_rows.dtype)
    elif mode == "replay":
        X_rows[np.ix_(r, cols)] = np.asarray(X_leaky[rows[r]])[:, leaky_cols]
    else:
        raise ValueError(mode)
    return int(len(r))
