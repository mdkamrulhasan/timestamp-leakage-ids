"""does our stock re-extraction reproduce the released BCCC flows, and what are the one-packet flows?

  python scripts/compare_release.py --ours <dir with our v1-stock CSV(s)> \
      --release /path/to/project/data/BCCC-CIC-IDS2017 [--out results/rootcause/pilot-vs-release]

1. Window: the capture-time range of our flows (both sides are written in Toronto local time, so timestamps compare
   directly). Release rows starting in that window are read from every CSV of the release.
2. Matching: a flow matches when source/destination IP and port and the start timestamp (microseconds) are equal.
   Flows starting in the last `--edge` seconds (default 300 = V1.0's activity timeout) are left out of the match
   rates, because the slice cuts them short.
3. For matched flows: share with equal packet counts and equal IAT columns (within 1e-4 s, or 1e-4 relative).
4. Release flows we do not match, by protocol: how many carry an epoch IAT value and how many have a one-packet
   direction (V1.0 as released skips UDP, so UDP rows of the release cannot be reproduced without the v1udp
   builds). Unmatched TCP flows whose 5-tuple we do have (start time differs) are counted separately.
5. One-packet flows in our output, split by the packet's TCP flags: ACK only (the final ACK split off after both
   FINs, as described by Pietikainen, arXiv 2612.12931), RST, SYN, other.

Writes <out>.md and <out>.json.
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

from src.data.load import normalize_name  # noqa: E402

KEY = ["src_ip", "src_port", "dst_ip", "dst_port", "timestamp"]
IAT = re.compile(r"^(fwd_|bwd_)?packets?_iat_")


def read_dir(path: Path, window=None) -> pd.DataFrame:
    files = sorted(f for f in (path.rglob("*") if path.is_dir() else [path])
                   if f.is_file() and re.search(r"\.csv\d*$", f.name))
    parts = []
    for f in files:
        for chunk in pd.read_csv(f, low_memory=False, chunksize=500_000):
            chunk.columns = [normalize_name(c) for c in chunk.columns]
            chunk["timestamp"] = pd.to_datetime(chunk["timestamp"].astype(str), format="mixed", errors="coerce")
            if window is not None:
                chunk = chunk[(chunk["timestamp"] >= window[0]) & (chunk["timestamp"] <= window[1])]
            if len(chunk):
                chunk = chunk.copy()
                chunk["source_file"] = f.name
                parts.append(chunk)
    if not parts:
        return pd.DataFrame(columns=KEY)
    df = pd.concat(parts, ignore_index=True)
    df["timestamp"] = df["timestamp"].dt.floor("us")
    for c in ("src_port", "dst_port"):
        df[c] = pd.to_numeric(df[c], errors="coerce").astype("Int64")
    return df


def epoch_any(d: pd.DataFrame) -> np.ndarray:
    """Any IAT column holding an absolute time (2001-2033 in epoch seconds)."""
    cols = [c for c in d.columns if IAT.search(c)]
    v = d[cols].apply(pd.to_numeric, errors="coerce").to_numpy(float) if cols else np.zeros((len(d), 0))
    return ((v > 1e9) & (v < 2e9)).any(axis=1)


def single_dir(d: pd.DataFrame) -> np.ndarray:
    out = np.zeros(len(d), bool)
    for c in ("packets_count", "fwd_packets_count", "bwd_packets_count"):
        if c in d.columns:
            out |= pd.to_numeric(d[c], errors="coerce").to_numpy() == 1
    return out


def by_protocol(d: pd.DataFrame) -> dict:
    if not len(d):
        return {}
    proto = d["protocol"].astype(str) if "protocol" in d.columns else pd.Series("?", index=d.index)
    e, sd = epoch_any(d), single_dir(d)
    out = {}
    for k in proto.value_counts().index:
        m = (proto == k).to_numpy()
        out[str(k)] = {"n": int(m.sum()), "epoch_iat": int((m & e).sum()), "one_packet_direction": int((m & sd).sum()),
                       "one_packet_flow": int((m & (pd.to_numeric(d.get("packets_count"), errors="coerce").to_numpy() == 1)).sum())
                       if "packets_count" in d.columns else None}
    return out


def one_packet_kinds(d: pd.DataFrame) -> dict:
    one = d[pd.to_numeric(d["packets_count"], errors="coerce") == 1]
    if not len(one):
        return {"one_packet_flows": 0}
    g = lambda c: pd.to_numeric(one[c], errors="coerce").fillna(0) if c in one.columns else pd.Series(0, index=one.index)  # noqa: E731
    syn, fin, rst, ack = g("syn_flag_counts"), g("fin_flag_counts"), g("rst_flag_counts"), g("ack_flag_counts")
    kinds = np.select([rst > 0, syn > 0, fin > 0, ack > 0], ["RST", "SYN", "FIN", "ACK only"], "other")
    vc = pd.Series(kinds).value_counts()
    return {"one_packet_flows": int(len(one)), "share_of_flows": round(len(one) / len(d), 4),
            "by_flag": {k: {"n": int(v), "share": round(v / len(one), 4)} for k, v in vc.items()}}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ours", required=True)
    ap.add_argument("--release", required=True)
    ap.add_argument("--edge", type=float, default=300)
    ap.add_argument("--out", default="results/rootcause/pilot-vs-release")
    a = ap.parse_args()
    ours = read_dir(Path(a.ours))
    lo, hi = ours["timestamp"].min(), ours["timestamp"].max()
    rel = read_dir(Path(a.release), (lo, hi))
    cut = hi - pd.Timedelta(seconds=a.edge)
    o_in, r_in = ours[ours["timestamp"] <= cut], rel[rel["timestamp"] <= cut]
    # Either side can repeat a key (two flows of one 5-tuple starting in the same microsecond). Keys must be unique
    # for the match: with a repeated key in our output the left merge below returned extra rows, so the mask no
    # longer lined up with r_in ("Item wrong length").
    n_dup = int(r_in.duplicated(KEY).sum())
    n_dup_ours = int(o_in.duplicated(KEY).sum())
    r_in, o_in = r_in.drop_duplicates(KEY), o_in.drop_duplicates(KEY)
    m = o_in.merge(r_in, on=KEY, how="inner", suffixes=("", "_rel"))
    hit = r_in.merge(o_in[KEY], on=KEY, how="left", indicator=True)["_merge"].eq("both").to_numpy()
    unmatched = r_in[~hit]
    tuple5 = KEY[:4]
    seen = set(map(tuple, o_in[tuple5].astype(str).to_numpy()))
    un_tcp = unmatched[unmatched.get("protocol", pd.Series("", index=unmatched.index)).astype(str).str.upper().isin(["TCP", "6"])]
    same_tuple = np.array([tuple(r) in seen for r in un_tcp[tuple5].astype(str).to_numpy()], bool) if len(un_tcp) else np.zeros(0, bool)
    res = {"window_local": [str(lo), str(hi)], "edge_s": a.edge,
           "ours_flows": int(len(ours)), "release_flows_in_window": int(len(rel)),
           "ours_before_edge": int(len(o_in)), "release_before_edge": int(len(r_in)), "matched": int(len(m)),
           "share_ours_matched": round(len(m) / max(len(o_in), 1), 4),
           "share_release_matched": round(len(m) / max(len(r_in), 1), 4),
           "release_duplicate_keys_dropped": n_dup,
           "ours_duplicate_keys": n_dup_ours,
           "release_matched_by_protocol": by_protocol(r_in[hit]),
           "release_unmatched_by_protocol": by_protocol(unmatched),
           "release_unmatched_tcp": int(len(un_tcp)),
           "release_unmatched_tcp_with_our_5tuple": int(same_tuple.sum()),
           "release_unmatched_tcp_examples": un_tcp[KEY + [c for c in ("packets_count", "duration", "label") if c in un_tcp.columns]]
                                             .head(10).astype(str).to_dict("records"),
           "release_files_in_window": rel["source_file"].value_counts().to_dict() if len(rel) else {}}
    if len(m):
        res["packets_count_equal"] = round(float((pd.to_numeric(m["packets_count"]) == pd.to_numeric(m["packets_count_rel"])).mean()), 4)
        cols = [c for c in ours.columns if IAT.search(c) and f"{c}_rel" in m.columns]
        eq = np.ones(len(m), bool)
        for c in cols:
            x, y = pd.to_numeric(m[c], errors="coerce").to_numpy(float), pd.to_numeric(m[f"{c}_rel"], errors="coerce").to_numpy(float)
            eq &= np.isclose(x, y, rtol=1e-4, atol=1e-4) | (np.isnan(x) & np.isnan(y))
        res["iat_columns_compared"] = cols
        res["iat_all_equal"] = round(float(eq.mean()), 4)
        lab_col = "label_rel" if "label_rel" in m.columns else ("label" if "label" in m.columns else None)
        if lab_col:
            # per release label: our stock leak rate vs. the release's own, on the same (matched) flows
            ours_e = epoch_any(m[[c for c in m.columns if IAT.search(c) and not c.endswith("_rel")]])
            rel_m = m[[c for c in m.columns if c.endswith("_rel")]].rename(columns=lambda c: c[:-4])
            rel_e = epoch_any(rel_m)
            lab = m[lab_col].astype(str)
            res["matched_leak_by_release_label"] = {
                k: {"n": int((lab == k).sum()), "ours_epoch": round(float(ours_e[(lab == k).to_numpy()].mean()), 4),
                    "release_epoch": round(float(rel_e[(lab == k).to_numpy()].mean()), 4)}
                for k in lab.value_counts().index[:30]}
    res["ours_one_packet"] = one_packet_kinds(ours)
    if len(rel):
        res["release_one_packet_in_window"] = one_packet_kinds(rel)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.with_suffix(".json").write_text(json.dumps(res, indent=1, default=str))
    pct = lambda x: f"{100 * x:.1f}%"  # noqa: E731
    lines = ["# Root cause: our stock re-extraction vs. the released BCCC flows", "",
             f"Window (Toronto local): {lo} .. {hi}; match rates leave out flows starting in the last {a.edge:g} s.", "",
             "| | ours | release |", "|---|---:|---:|",
             f"| flows in window | {len(ours):,} | {len(rel):,} |",
             f"| flows before the edge | {len(o_in):,} | {len(r_in):,} |",
             f"| matched (5-tuple + start time) | {pct(res['share_ours_matched'])} | {pct(res['share_release_matched'])} |"]
    if len(m):
        lines += ["", f"Matched flows: packet counts equal in {pct(res['packets_count_equal'])}, all {len(res['iat_columns_compared'])} "
                      f"shared IAT columns equal in {pct(res['iat_all_equal'])}."]
    if len(rel):
        lines += ["", "Release flows before the edge, by protocol (matched by us / not matched):", "",
                  "| protocol | matched | not matched | not matched with epoch IAT | not matched with a 1-packet direction |",
                  "|---|---:|---:|---:|---:|"]
        mp, up = res["release_matched_by_protocol"], res["release_unmatched_by_protocol"]
        for k in sorted(set(mp) | set(up)):
            u = up.get(k, {"n": 0, "epoch_iat": 0, "one_packet_direction": 0})
            lines.append(f"| {k} | {mp.get(k, {}).get('n', 0):,} | {u['n']:,} | {u['epoch_iat']:,} | {u['one_packet_direction']:,} |")
        lines.append(f"\nUnmatched TCP flows: {res['release_unmatched_tcp']:,}, of which {res['release_unmatched_tcp_with_our_5tuple']:,} "
                     f"have a 5-tuple we also produced (start time differs). Duplicate keys dropped: release {n_dup:,}, ours {n_dup_ours:,}.")
    if res.get("matched_leak_by_release_label"):
        lines += ["", "Matched flows by release label (epoch IAT in our stock output vs. in the release):", "",
                  "| label | flows | ours | release |", "|---|---:|---:|---:|"]
        for k, v in res["matched_leak_by_release_label"].items():
            lines.append(f"| {k} | {v['n']:,} | {pct(v['ours_epoch'])} | {pct(v['release_epoch'])} |")
    for name, k in (("ours", "ours_one_packet"), ("release", "release_one_packet_in_window")):
        op = res.get(k)
        if op and op.get("one_packet_flows"):
            kinds = ", ".join(f"{f} {pct(v['share'])}" for f, v in op["by_flag"].items())
            lines.append(f"\nOne-packet flows ({name}): {op['one_packet_flows']:,} = {pct(op['share_of_flows'])} of flows; by flag: {kinds}.")
    md = "\n".join(lines) + "\n"
    out.with_suffix(".md").write_text(md)
    print(md)
    print(f"Wrote {out.with_suffix('.md')} and {out.with_suffix('.json')}")


if __name__ == "__main__":
    main()
