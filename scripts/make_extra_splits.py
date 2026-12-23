"""Extra holdout folds for the leakage paper, built from the feature cache (no CSV needed).

python scripts/make_extra_splits.py --config configs/data/cloud_ddos_2024.yaml

day2: the five scenarios captured on the second attack day (Dec 19: Flag-RST-ACK, Flag-SYN-TFO,
      Flag-SYN-TIME, Flag-OSYN, Flag-OSYNP) are held out together; the 12 scenarios of the first day are
      known. A "later, unseen attacks" test that needs no family grouping. Cuts across the SYN and ACK/RST
      families, so the known set still holds siblings of some held-out scenarios.
Uses the same benign test slice and seed as make_splits.py (same RNG draw), so benign test flows match the
family and scenario folds. Writes data/splits/<dataset>/extra/<fold>/.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.data.config import REPO_ROOT, load_config  # noqa: E402
from src.data.features import load_feature_cache  # noqa: E402
from src.data.splits import group_holdout_splits, save_split  # noqa: E402

EXTRA = {
    "day2": ["attack-tcp-flag-rst-ack", "attack-tcp-flag-syn-tfo", "attack-tcp-flag-syn-time",
             "attack-tcp-flag-osyn", "attack-tcp-flag-osynp"],
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--dataset", default=None, help="default: name in the config")
    a = ap.parse_args()
    cfg = load_config(a.config)
    ds = a.dataset or cfg["name"]
    s = cfg["split"]
    c = load_feature_cache(REPO_ROOT / "data" / "processed" / ds)
    df = pd.DataFrame({"label": c["label"], "is_attack": c["is_attack"], "family": c["family"]})
    for fold, labs in EXTRA.items():
        missing = set(labs) - set(df["label"])
        if missing:
            print(f"warning: {fold}: labels not in data: {sorted(missing)}")
        att = df["is_attack"].to_numpy() == 1
        df["grp"] = "benign"
        df.loc[att, "grp"] = "known"
        df.loc[att & df["label"].isin(labs).to_numpy(), "grp"] = fold
        sp = group_holdout_splits(df, "grp", s["seed"], s["test_frac"], s["val_frac"], s["benign_test_frac"])[fold]
        out = REPO_ROOT / "data" / "splits" / ds / "extra" / fold
        save_split(sp, out, {"dataset": ds, "protocol": "extra", "held_out": fold, "labels": labs,
                             "seed": s["seed"], "n_rows": int(len(df))})
        print(f"{fold}: {len(sp['test_unseen']):,} held-out flows -> {out}")


if __name__ == "__main__":
    main()
