"""Recompute every result JSON from its saved per-flow scores with the current metrics.

python scripts/rescore.py --dataset bccc-cpacket-cloud-ddos-2024

Needed after the switch to exact-FPR operating points (randomized ties, src/eval/metrics.py,
2026-12-16): no model is retrained. For each results/raw/<dataset>/<protocol>/<fold>/<run>_seed<k>.json
the matching results/scores/... .npz (test scores, benign validation scores, test indices) is re-evaluated
and the metric fields of the JSON are replaced; run metadata (fit time, device, n_train, ...) is kept.
Runs without saved scores are listed at the end and left unchanged.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.data.config import REPO_ROOT  # noqa: E402
from src.data.features import load_feature_cache  # noqa: E402
from src.eval.metrics import evaluate  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="bccc-cpacket-cloud-ddos-2024")
    a = ap.parse_args()

    c = load_feature_cache(REPO_ROOT / "data" / "processed" / a.dataset)
    y_all, lab_all = c["is_attack"], c["label"]
    raw = REPO_ROOT / "results" / "raw" / a.dataset
    scores = REPO_ROOT / "results" / "scores" / a.dataset
    splits = REPO_ROOT / "data" / "splits" / a.dataset
    unseen_cache: dict[tuple[str, str], np.ndarray] = {}
    done, missing = 0, []
    for js in sorted(raw.rglob("*.json")):
        proto, fold = js.parent.parent.name, js.parent.name
        npz = scores / proto / fold / (js.stem + ".npz")
        if not npz.exists():
            missing.append(str(js.relative_to(REPO_ROOT)))
            continue
        z = np.load(npz)
        idx = z["test_idx"]
        unseen = None
        if proto != "random":
            key = (proto, fold)
            if key not in unseen_cache:
                unseen_cache[key] = np.load(splits / proto / fold / "test_unseen.npy")
            unseen = np.isin(idx, unseen_cache[key])
        old = json.loads(js.read_text())
        new = evaluate(np.asarray(z["test"]), y_all[idx], unseen, np.asarray(z["val_benign"]), labels=lab_all[idx])
        key = "tpr_unseen@0.01" if unseen is not None else "tpr@0.01"
        before, fpr_before = old.get(key), old.get("fpr_test@0.01")
        old.update(new)
        old["rescored"] = time.strftime("%Y-%m-%d %H:%M")
        js.write_text(json.dumps(old, indent=2))
        done += 1
        if before is not None and abs(before - new[key]) > 0.01:
            print(f"{proto}/{fold} {js.stem}: {key} {before:.3f} -> {new[key]:.3f} "
                  f"(test FPR {fpr_before:.4f} -> {new['fpr_test@0.01']:.4f})")
    print(f"rescored {done} runs; {len(missing)} without saved scores")
    for m in missing:
        print("  no scores:", m)


if __name__ == "__main__":
    main()
