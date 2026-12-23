"""root cause: does NTLFlowLyzer write the capture time into IAT features exactly when a direction has one packet?

NTLFlowLyzer's `features/utils.py::calculate_IAT` (unchanged from the first commit, Nov 2023, to d99cd53, May 2026)
returns the list of packet timestamps unchanged when it holds fewer than two packets. So for a flow, or a flow
direction, with exactly one packet, the "inter-arrival time" list is [absolute capture time] and mean/max/min/
total/median/mode of the IATs all equal the epoch time of that packet (std/variance/skew/CoV come out as 0).

Prediction, per column group:
    packets_iat_*      (6 cols) carry the epoch value  <=>  packets_count     == 1
    fwd_packets_iat_*  (6 cols) carry the epoch value  <=>  fwd_packets_count == 1
    bwd_packets_iat_*  (6 cols) carry the epoch value  <=>  bwd_packets_count == 1

This script tests that prediction on any NTLFlowLyzer output and reports the T2 leak rate with the same tests as
the audit (src/audit/checks.py: epoch window around the capture period, and the "diagonal": value equals the
flow's own timestamp up to a clock offset). It needs no label column, so it also runs on our re-extracted CSVs.

  python scripts/rootcause_check.py <name>=<csv|folder|parquet> [<name>=<...> ...] [--out results/rootcause/check]

Examples:
  # released BCCC data, from the audit's cached 5% samples (no re-read of the big CSVs)
  python scripts/rootcause_check.py cic2017-bccc=data/processed/audit/bccc-cic-ids2017-f0.05-s0.parquet
  # our re-extraction (stock vs patched NTLFlowLyzer) of the same PCAP
  python scripts/rootcause_check.py stock=$OUT/stock patched=$OUT/patched

Writes <out>.json and <out>.md.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.audit.checks import UNITS, capture_window, diagonal  # noqa: E402
from src.data.load import normalize_name  # noqa: E402

GROUPS = {"total": ("packets_count", re.compile(r"^packets?_iat_")),
          "fwd": ("fwd_packets_count", re.compile(r"^fwd_packets?_iat_")),
          "bwd": ("bwd_packets_count", re.compile(r"^bwd_packets?_iat_"))}
STAT = re.compile(r"_iat_(mean|max|min|total|median|mode|std|variance|skewness|cov)$")


def read_any(path: str, nrows: int | None) -> pd.DataFrame:
    p = Path(path)
    if p.is_dir():
        files = sorted(f for f in p.rglob("*") if f.is_file() and re.search(r"\.(csv\d*|parquet)$", f.name))
    else:
        files = [p]
    if not files:
        raise SystemExit(f"{path}: no CSV/Parquet files")
    parts = []
    for f in files:
        d = pd.read_parquet(f) if f.suffix == ".parquet" else pd.read_csv(f, nrows=nrows, low_memory=False)
        d = d.copy()
        d["__file"] = f.name
        parts.append(d)
    df = pd.concat(parts, ignore_index=True)
    df.columns = [c if c == "__file" else normalize_name(c) for c in df.columns]
    return df


def capture_seconds(df: pd.DataFrame) -> np.ndarray:
    """Flow start time in seconds, read as if the timestamp column were UTC (the diagonal finds the offset)."""
    if "timestamp" not in df.columns:
        return np.full(len(df), np.nan)
    ts = pd.to_datetime(df["timestamp"].astype(str), format="mixed", errors="coerce")
    return (ts - pd.Timestamp("1970-01-01")).dt.total_seconds().to_numpy(float)


def analyse(name: str, df: pd.DataFrame) -> dict:
    t = capture_seconds(df)
    lo, hi = capture_window(t) if np.isfinite(t).sum() > 100 else (1.26e9, 1.9e9)   # else 2010-2030
    res = {"name": name, "n_flows": int(len(df)), "timestamp_parsed": round(float(np.isfinite(t).mean()), 4),
           "groups": {}, "columns": {}}
    any_epoch, any_diag = np.zeros(len(df), bool), np.zeros(len(df), bool)
    offsets = {}
    for g, (count_col, pat) in GROUPS.items():
        cols = [c for c in df.columns if pat.search(c)]
        if not cols:
            continue
        g_epoch = np.zeros(len(df), bool)
        for c in cols:
            v = pd.to_numeric(df[c], errors="coerce").to_numpy(float)
            w = (v >= lo) & (v <= hi)            # seconds: NTLFlowLyzer IATs are in seconds
            g_epoch |= w
            on = np.zeros(len(v), bool)
            if np.isfinite(t).any() and w.any():
                off, on, _ = diagonal(v, t, w)
                offsets[c] = round(off / 3600, 2)
            any_diag |= on
            res["columns"][c] = {"share_epoch": round(float(w.mean()), 5), "share_on_diagonal": round(float(on.mean()), 5)}
        any_epoch |= g_epoch
        row = {"columns": len(cols)}
        if count_col in df.columns:
            single = pd.to_numeric(df[count_col], errors="coerce").to_numpy() == 1
            tab = pd.crosstab(pd.Series(single, name="single"), pd.Series(g_epoch, name="epoch"))
            n = lambda a, b: int(tab.loc[a, b]) if a in tab.index and b in tab.columns else 0  # noqa: E731
            row.update({"count_col": count_col,
                        "single_and_epoch": n(True, True), "single_no_epoch": n(True, False),
                        "multi_and_epoch": n(False, True), "multi_no_epoch": n(False, False),
                        "share_single": round(float(single.mean()), 5),
                        "share_epoch": round(float(g_epoch.mean()), 5),
                        "agreement": round(float((single == g_epoch).mean()), 6)})
            # which statistics carry the value in single-packet flows
            if single.any():
                row["stats_epoch_when_single"] = sorted({STAT.search(c).group(1) for c in cols if STAT.search(c)
                                                         and ((pd.to_numeric(df.loc[single, c], errors="coerce") >= lo)
                                                              & (pd.to_numeric(df.loc[single, c], errors="coerce") <= hi)).mean() > 0.99})
        res["groups"][g] = row
    has_t = np.isfinite(t)
    res["flows_with_epoch_value"] = round(float(any_epoch.mean()), 5)
    res["flows_on_diagonal"] = round(float(any_diag[has_t].mean()), 5) if has_t.any() else None
    res["clock_offset_h"] = sorted(set(offsets.values()))
    if all(GROUPS[g][0] in df.columns for g in GROUPS):
        pred = np.zeros(len(df), bool)
        for g, (count_col, _) in GROUPS.items():
            pred |= pd.to_numeric(df[count_col], errors="coerce").to_numpy() == 1
        res["flows_with_single_packet_direction"] = round(float(pred.mean()), 5)
        res["flow_level_agreement"] = round(float((pred == any_epoch).mean()), 6)
    if "label" in df.columns:
        lab = df["label"].astype(str).str.lower()
        res["by_label"] = {k: round(float(any_epoch[(lab == k).to_numpy()].mean()), 4)
                           for k in lab.value_counts().index[:30]}
    return res


def to_md(results: list[dict]) -> str:
    out = ["# Root cause: epoch values in NTLFlowLyzer IAT features vs. single-packet directions", "",
           "| run | flows | flows with epoch IAT | on diagonal | flows with a 1-packet direction | flow-level agreement | clock offset (h) |",
           "|---|---:|---:|---:|---:|---:|---|"]
    pct = lambda x: "-" if x is None else f"{100 * x:.2f}%"  # noqa: E731
    for r in results:
        out.append(f"| {r['name']} | {r['n_flows']:,} | {pct(r['flows_with_epoch_value'])} | {pct(r['flows_on_diagonal'])} | "
                   f"{pct(r.get('flows_with_single_packet_direction'))} | {pct(r.get('flow_level_agreement'))} | "
                   f"{', '.join(map(str, r['clock_offset_h'])) or '-'} |")
    out += ["", "Per column group (epoch value in any IAT column of the group vs. that direction's packet count == 1):", "",
            "| run | group | 1 pkt & epoch | 1 pkt, no epoch | >1 pkt & epoch | >1 pkt, no epoch | agreement | statistics carrying it |",
            "|---|---|---:|---:|---:|---:|---:|---|"]
    for r in results:
        for g, row in r["groups"].items():
            if "agreement" in row:
                out.append(f"| {r['name']} | {g} | {row['single_and_epoch']:,} | {row['single_no_epoch']:,} | "
                           f"{row['multi_and_epoch']:,} | {row['multi_no_epoch']:,} | {pct(row['agreement'])} | "
                           f"{', '.join(row.get('stats_epoch_when_single', [])) or '-'} |")
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inputs", nargs="+", help="name=path (CSV file, folder of NTLFlowLyzer CSVs, or Parquet)")
    ap.add_argument("--out", default="results/rootcause/check")
    ap.add_argument("--nrows", type=int, help="read at most this many rows per CSV file")
    a = ap.parse_args()
    results = []
    for item in a.inputs:
        name, _, path = item.rpartition("=") if "=" in item else (Path(item).stem, "", item)
        df = read_any(path, a.nrows)
        r = analyse(name, df)
        r["path"] = path
        results.append(r)
        print(json.dumps({k: v for k, v in r.items() if k != "columns"}, indent=1), flush=True)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.with_suffix(".json").write_text(json.dumps(results, indent=1))
    md = to_md(results)
    out.with_suffix(".md").write_text(md)
    print(md)
    print(f"Wrote {out.with_suffix('.md')} and {out.with_suffix('.json')}")


if __name__ == "__main__":
    main()
