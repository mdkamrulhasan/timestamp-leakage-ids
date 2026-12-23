"""Build random and zero-day holdout splits.

Example (Mac):     python scripts/make_splits.py --config configs/data/cloud_ddos_2024.yaml
Example (cluster): python scripts/make_splits.py --config configs/data/cloud_ddos_2024.yaml \
                       --data-dir /scratch/$USER/data/bccc-cpacket-cloud-ddos-2024
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.data.config import REPO_ROOT, load_config  # noqa: E402
from src.data.features import save_feature_cache  # noqa: E402
from src.data.leakage import leakage_columns, time_predictability  # noqa: E402
from src.data.load import epoch_like_share, numeric_features, read_flows  # noqa: E402
from src.data.splits import group_holdout_splits, random_split, save_split  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--data-dir")
    ap.add_argument("--out", default=None, help="default: data/splits/<dataset name>")
    ap.add_argument("--nrows", type=int, default=None, help="rows per file, for quick tests")
    ap.add_argument("--allow-epoch", action="store_true",
                    help="skip the epoch-value guard (only for the deliberately leaky audit copy)")
    ap.add_argument("--no-cache", action="store_true", help="skip writing data/processed feature cache")
    a = ap.parse_args()

    cfg = load_config(a.config, a.data_dir)
    s = cfg["split"]
    df = read_flows(cfg, nrows=a.nrows)
    leak = leakage_columns(df.columns, cfg.get("leakage_patterns", []))
    meta_cols = ["label", "coarse_label", "is_attack", "family", "source_file"]
    # Guard: no model feature may still hold Unix timestamps (see iat_fix in the config).
    share = epoch_like_share(df.drop(columns=[c for c in leak + meta_cols if c in df.columns]))
    if (share > 0.001).any() and a.allow_epoch:
        print(f"WARNING: epoch-like values kept on purpose (--allow-epoch):\n{share[share > 0.001].round(4).to_string()}")
    elif (share > 0.001).any():
        sys.exit("Epoch-like values remain in features (share of rows):\n"
                 f"{share[share > 0.001].round(4).to_string()}\nFix them (iat_fix in the config) before splitting.")
    out = Path(a.out) if a.out else REPO_ROOT / "data" / "splits" / cfg["name"]
    base = {"dataset": cfg["name"], "n_rows": len(df), "seed": s["seed"], "nrows_per_file": a.nrows}

    save_split(random_split(df, s["seed"], s["test_frac"], s["val_frac"]), out / "random",
               {**base, "protocol": "random"})
    protocols = {"scenario": "label"}
    if cfg.get("families"):
        protocols["family"] = "family"
    for proto, col in protocols.items():
        for g, sp in group_holdout_splits(df, col, s["seed"], s["test_frac"], s["val_frac"],
                                          s["benign_test_frac"]).items():
            save_split(sp, out / proto / g, {**base, "protocol": proto, "group_col": col, "held_out": g})
    print(f"Wrote splits for {len(df):,} rows to {out}")
    feats = numeric_features(df, exclude=leak + meta_cols, fill=False)
    tp = time_predictability(df, feats, seed=s["seed"])
    (out / "time_leak_check.json").write_text(json.dumps(tp, indent=2))
    print(f"Time-leak check (predict benign capture time from features): {tp}")
    if not a.no_cache:
        cache = save_feature_cache(df, leak, REPO_ROOT / "data" / "processed" / cfg["name"])
        print(f"Wrote feature cache to {cache}")


if __name__ == "__main__":
    main()
