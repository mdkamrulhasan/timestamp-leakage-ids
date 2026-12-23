"""Cross-dataset timestamp-leak audit.

  python scripts/leak_audit.py list                        # datasets in configs/audit/datasets.yaml, files found
  python scripts/leak_audit.py inspect <dataset|path>      # header, detected label/time columns (seconds; login node ok)
  python scripts/leak_audit.py run <dataset|path>          # sample (cached as Parquet) + checks T1-T5 + time oracle
  python scripts/leak_audit.py sample <dataset|path>       # only the sampling step

Options for run/sample: --sample-frac 0.05 --seed 0 --max-rows 400000 --label-col X --time-col Y --time-unit ms
--dayfirst --refresh (ignore the cached sample).

Outputs: results/audit/<name>.json, results/tables/audit-<name>.md, results/audit/inspect-<name>.md.
Then `python scripts/summarize_audit.py` writes the cross-dataset matrix.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import warnings

import numpy as np
import pandas as pd

warnings.simplefilter("ignore", pd.errors.PerformanceWarning)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.audit.checks import prepare, run_all  # noqa: E402
from src.audit.io import (LABEL_CANDIDATES, REPO_ROOT, ZipMember, _is_benign, detect_flag, is_os_junk, open_bytes, detect_label, detect_time, get_spec, head_csv,  # noqa: E402
                          load_registry, read_sample, time_like_columns)
from src.audit.report import dataset_report  # noqa: E402
from src.data.load import normalize_name  # noqa: E402

CACHE = REPO_ROOT / "data" / "processed" / "audit"
OUT = REPO_ROOT / "results" / "audit"


def log(*a):
    print(*a, flush=True)


def cmd_list(_):
    for name, spec in load_registry().items():
        files, warn = spec.files()
        gb = sum(f.stat().st_size for f in files) / 1e9
        note = list(warn)
        nz = sum(isinstance(f, ZipMember) for f in files)
        if nz:
            note.insert(0, f"{nz} of them read inside zip files")
        if not files and spec.roots():
            kinds = other_kinds(spec)
            note.append(f"no CSV found; folder holds {kinds}" if kinds else "no CSV found; folder is empty")
        log(f"{name:30s} {len(files):3d} CSV {gb:7.1f} GB  {'; '.join(note)}")


def cmd_inspect(a):
    spec = get_spec(a.dataset, label_col=a.label_col, time_col=a.time_col, time_unit=a.time_unit)
    files, warn = spec.files()
    o = [f"# Inspect: {a.dataset}", "", f"data_root: {spec.data_root}", ""] + [f"> Warning: {w}" for w in warn]
    heads, used = [], []
    if len(files) > a.max_files:                      # e.g. cPacket: thousands of per-pcap CSVs
        o += ["", f"{len(files):,} CSV files; reading the first rows of {a.max_files} spread evenly over them."]
        files = [files[i] for i in np.linspace(0, len(files) - 1, a.max_files).astype(int)]
    o += ["", "| file | size | header columns |", "|---|---|---|"]
    for f in files:
        with open_bytes(f) as fh:
            hdr = fh.readline().decode("latin-1").strip()
        row = f"| {_rel(f, spec.data_root)} | {f.stat().st_size / 1e6:,.1f} MB | {hdr.count(',') + 1} |"
        try:
            h = head_csv(f, a.nrows)
        except Exception as e:  # noqa: BLE001 - report the file and go on
            o.append(row + f" **could not parse: {type(e).__name__}: {str(e)[:120]}** |")
            continue
        o.append(row)
        h.columns = [normalize_name(c) for c in h.columns]
        h = h.copy()                                   # de-fragment: avoids PerformanceWarning spam
        h["source_file"] = f.name
        heads.append(h)
        used.append(f)
    other = other_files(spec)
    if other:
        o += ["", "Other files in the dataset folders (not read):", ""] + [f"- {x}" for x in other]
    if not heads:
        log("\n".join(o + ["", "No readable CSV files found."]))
        return
    sigs = {}
    for f, h in zip(used, heads):
        sigs.setdefault(tuple(h.columns), []).append(f.name)
    o += ["", f"{len(sigs)} distinct header layout(s)."]
    df = pd.concat(heads, ignore_index=True)
    lc, how = detect_label(df, spec)
    tc, t, thow = detect_time(df, spec)
    o += ["", f"- label column: `{lc}` ({how})"]
    if lc:
        vc = df[lc].astype(str).str.strip().value_counts().head(25)
        ben = _is_benign(pd.Series(vc.index), spec.benign).to_numpy()
        o += ["  values in the first rows: " + ", ".join(f"{k} ({v}{', benign' if b else ''})"
                                                   for (k, v), b in zip(vc.items(), ben))]
    fc = detect_flag(df, spec, lc)
    if fc:
        o += [f"- benign/attack flag: `{fc}` (benign/attack decided by it; class names from `{lc}`)"]
    others = [c for c in LABEL_CANDIDATES if c in df.columns and c not in (lc, fc)]
    for c in others[:4]:
        vc = df[c].astype(str).str.strip().value_counts().head(12)
        o += [f"- other label-like column `{c}`: " + ", ".join(f"{k} ({v})" for k, v in vc.items())]
    if fc:
        vc = df[fc].astype(str).str.strip().value_counts().head(5)
        o += [f"  `{fc}` values: " + ", ".join(f"{k} ({v})" for k, v in vc.items())]
    o += [f"- capture time: `{tc}` ({thow})"]
    if t is not None:
        un = df[tc].notna() & t.isna()
        if un.any():
            per = df.loc[un, "source_file"].value_counts()
            o += [f"  unusable timestamps in the head rows: {int(un.sum()):,} "
                  f"({', '.join(f'{k}: {v}' for k, v in per.items())}); e.g. `{df.loc[un, tc].iloc[0]}`"]
            t = t[~un]
    if t is not None:
        i0 = t.dropna().index[0]
        o += [f"  e.g. `{df.loc[i0, tc]}` -> {pd.to_datetime(t[i0], unit='s')} UTC; "
              f"range in head rows {pd.to_datetime(t.min(), unit='s')} .. {pd.to_datetime(t.max(), unit='s')}"]
    o += [f"- T1 time-like columns: {', '.join(time_like_columns(df.columns)) or 'none'}", "",
          "Columns per layout (normalized names):", ""]
    for cols, fs in sigs.items():
        o += [f"- {', '.join(fs[:5])}{' ...' if len(fs) > 5 else ''} ({len(cols)} columns): `{', '.join(cols)}`", ""]
    text = "\n".join(o)
    log(text)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"inspect-{spec.name}.md").write_text(text)
    log(f"\nWrote {OUT / f'inspect-{spec.name}.md'}")


def other_kinds(spec) -> str:
    """Summary of non-CSV files under the dataset folders, e.g. '3 .zip (12.0 GB), 1 .pdf (0.0 GB)'."""
    from collections import Counter
    n, size = Counter(), Counter()
    for root in spec.roots():
        for f in (root.rglob("*") if root.is_dir() else [root]):
            if f.is_file() and not is_os_junk(f):
                ext = "".join(f.suffixes[-2:]).lower() or "(no extension)"
                n[ext] += 1
                size[ext] += f.stat().st_size
    return ", ".join(f"{n[e]} {e} ({size[e] / 1e9:.1f} GB)" for e, _ in n.most_common(6))


def other_files(spec, limit=40) -> list[str]:
    """Files in the dataset folders that the glob does not pick up (zips, docs, ...), with sizes."""
    out = []
    for p in spec.paths:
        p = Path(os.path.expandvars(p))
        p = p if p.is_absolute() else Path(spec.data_root) / p
        if p.is_dir():
            for f in sorted(p.rglob("*")):
                if f.is_file() and not is_os_junk(f) and not f.match(spec.glob) and not f.name.lower().endswith((".csv", ".zip")):
                    out.append(f"{_rel(f, spec.data_root)} ({f.stat().st_size / 1e6:,.1f} MB)")
    return out[:limit] + ([f"... {len(out) - limit} more"] if len(out) > limit else [])


def _rel(f, root: str) -> str:
    if isinstance(f, ZipMember):
        return f"{_rel(f.zip_path, root)}::{f.member}"
    try:
        return str(f.relative_to(root)) if root else str(f)
    except ValueError:
        return str(f)


def cache_paths(name: str, frac: float, seed: int) -> tuple[Path, Path]:
    """Cached sample + meta for (dataset, fraction, seed). Older versions used Path.with_suffix on
    "<name>-f0.05-s0", which cut at the decimal point ("<name>-f0.parquet"), so fraction and seed were
    lost from the name. Such a file is renamed here when its meta records the same fraction and seed."""
    stem = f"{name}-f{frac:g}-s{seed}"
    pq, mj = CACHE / f"{stem}.parquet", CACHE / f"{stem}.meta.json"
    old = CACHE / Path(stem).with_suffix(".parquet").name, CACHE / Path(stem).with_suffix(".meta.json").name
    if not pq.exists() and old[0].exists() and old[1].exists() and old[0] != pq:
        m = json.loads(old[1].read_text())
        if m.get("sample_frac") == frac and m.get("seed") == seed:
            old[0].rename(pq)
            old[1].rename(mj)
            log(f"renamed old cache {old[0].name} -> {pq.name}")
    return pq, mj


def load_or_sample(a, spec):
    CACHE.mkdir(parents=True, exist_ok=True)
    pq, mj = cache_paths(spec.name + ("-allattacks" if a.keep_attacks else ""), a.sample_frac, a.seed)
    if pq.exists() and mj.exists() and not a.refresh:
        log(f"cached sample: {pq}")
        return pd.read_parquet(pq), json.loads(mj.read_text())
    t0 = time.time()
    log(f"sampling {spec.name} at {a.sample_frac:g}")
    df, meta = read_sample(spec, a.sample_frac, a.seed, log=log, keep_attacks=a.keep_attacks)
    meta["sample_seconds"] = round(time.time() - t0, 1)
    for c in df.columns:
        if df[c].dtype == object:
            df[c] = df[c].astype("string")
    df.to_parquet(pq, index=False)
    mj.write_text(json.dumps(meta, indent=1))
    log(f"sampled {len(df):,} rows in {meta['sample_seconds']} s -> {pq}")
    return df, meta


def cmd_sample(a):
    spec = get_spec(a.dataset)
    load_or_sample(a, spec)


def cmd_run(a):
    spec = get_spec(a.dataset, label_col=a.label_col, time_col=a.time_col, time_unit=a.time_unit,
                    dayfirst=True if a.dayfirst else None)
    df, meta = load_or_sample(a, spec)
    for c in df.columns:
        if str(df[c].dtype) == "string":
            df[c] = df[c].astype(object)
    d = prepare(df, spec)
    del df
    log(f"{len(d.y):,} flows, {int(d.y.sum()):,} attack, {d.X.shape[1]} features; info {d.info}")
    res = run_all(d, max_rows=a.max_rows, seed=a.seed, blocks=tuple(a.blocks), log=log)
    res["meta"] = meta
    res["spec"] = {"display": spec.display, "meter": spec.meter, "paths": spec.paths}
    # --keep-attacks over-represents attacks, so its shares are not the release's: kept out of the matrix
    out = OUT / "allattacks" if a.keep_attacks else OUT
    tag = f"{spec.name}-allattacks" if a.keep_attacks else spec.name
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{spec.name}.json").write_text(json.dumps(res, indent=1, default=_json))
    md = dataset_report(tag, spec, res, meta)
    dst = REPO_ROOT / "results" / "tables" / f"audit-{tag}.md"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(md)
    log(md)
    log(f"Wrote {dst} and {out / f'{spec.name}.json'}")


def _json(o):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    return str(o)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    for name in ("inspect", "sample", "run"):
        p = sub.add_parser(name)
        p.add_argument("dataset", help="name in configs/audit/datasets.yaml, or a CSV file/folder")
        p.add_argument("--label-col")
        p.add_argument("--time-col")
        p.add_argument("--time-unit", choices=["s", "ms", "us", "ns"])
        if name == "inspect":
            p.add_argument("--nrows", type=int, default=5000)
            p.add_argument("--max-files", type=int, default=40, help="files to read the first rows of")
        else:
            p.add_argument("--sample-frac", type=float, default=0.05)
            p.add_argument("--seed", type=int, default=0)
            p.add_argument("--refresh", action="store_true")
            p.add_argument("--keep-attacks", action="store_true",
                           help="keep every attack flow, sample benign at --sample-frac (rare attacks); "
                                "separate cache and outputs with suffix -allattacks")
            p.add_argument("--max-rows", type=int, default=400_000, help="cap on flows per classifier")
            p.add_argument("--blocks", type=int, nargs="+", default=[1, 10, 60], help="T5 block lengths, minutes")
            p.add_argument("--dayfirst", action="store_true")
    a = ap.parse_args()
    {"list": cmd_list, "inspect": cmd_inspect, "sample": cmd_sample, "run": cmd_run}[a.cmd](a)


if __name__ == "__main__":
    main()
