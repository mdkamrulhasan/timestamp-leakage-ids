"""Save each flow's capture time next to the feature cache, row-aligned with it (needed by Injection study).

python scripts/save_timestamps.py --config configs/data/cloud_ddos_2024.yaml --data-dir "$DATA" \
    --also bccc-cpacket-cloud-ddos-2024-leaky

Reads only the label and timestamp columns, applies the same row filtering as make_splits.py (read_flows), and
writes data/processed/<dataset>/timestamp.npy (float64 Unix seconds as written in the CSV's timestamp column,
NaN if unparsable). Refuses to write if the row count or the label sequence differs from the cache, so a
misaligned file can never be used. `--also` copies it to other caches built from the same CSV (the leaky copy).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.data.config import REPO_ROOT, load_config  # noqa: E402
from src.data.features import load_feature_cache  # noqa: E402
from src.data.leakage import to_epoch_seconds  # noqa: E402
from src.data.load import normalize_name, read_flows  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--data-dir")
    ap.add_argument("--time-col", default="timestamp", help="normalized name of the capture-time column")
    ap.add_argument("--also", nargs="*", default=[], help="other dataset caches with the same rows")
    a = ap.parse_args()

    cfg = load_config(a.config, a.data_dir)
    want = {a.time_col, *cfg["label_col_candidates"]}
    if cfg.get("binary_col"):
        want.add(cfg["binary_col"])
    df = read_flows(cfg, usecols=lambda c: normalize_name(c) in want)
    ts = to_epoch_seconds(df[a.time_col]).to_numpy(np.float64)
    print(f"{len(ts):,} rows; timestamps parsed for {np.isfinite(ts).mean():.1%}; "
          f"range {np.nanmin(ts):.0f} .. {np.nanmax(ts):.0f}")
    for name in [cfg["name"], *a.also]:
        proc = REPO_ROOT / "data" / "processed" / name
        cache = load_feature_cache(proc)
        if len(cache["label"]) != len(ts) or not np.array_equal(cache["label"], df["label"].to_numpy(str)):
            sys.exit(f"{name}: cache rows ({len(cache['label']):,}) are not aligned with the CSV rows "
                     f"({len(ts):,}); rebuild the cache with make_splits.py first")
        np.save(proc / "timestamp.npy", ts)
        print(f"wrote {proc / 'timestamp.npy'}")


if __name__ == "__main__":
    main()
