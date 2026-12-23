"""Schedule confounding across datasets. See src/audit/confound.py for the checks.

  python scripts/confound_check.py <dataset> [--seeds 0 1 2] [--max-rows 200000] [--checks abc] [--keep-attacks]

Reads the cached audit sample data/processed/audit/<dataset>-f0.05-s0.parquet written by
`scripts/leak_audit.py run` (it stops if the cache is missing, unless --allow-sample is given, which re-reads the
release: hours for the large ones). --keep-attacks uses the <dataset>-allattacks cache (every attack flow + 5%
benign; cPacket-IDS-2026 has only 2,533 attack flows in the plain 5% sample).

Outputs: results/confound/<dataset>.json and results/tables/confound-<dataset>.md.
Then `python scripts/summarize_confound.py` writes the cross-dataset table and the CSV behind the confounding figure.
"""
from __future__ import annotations

import argparse
import json
import sys
import warnings
from pathlib import Path

import numpy as np
import pandas as pd

warnings.simplefilter("ignore", pd.errors.PerformanceWarning)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.leak_audit import _json, cache_paths, load_or_sample, log  # noqa: E402
from src.audit.checks import prepare  # noqa: E402
from src.audit.confound import run_confound  # noqa: E402
from src.audit.io import REPO_ROOT, get_spec  # noqa: E402

OUT = REPO_ROOT / "results" / "confound"


def _f(x, nd=3):
    return "" if x is None or (isinstance(x, float) and not np.isfinite(x)) else f"{x:.{nd}f}"


def report(tag: str, spec, r: dict) -> str:
    o = [f"# Schedule confounding: {spec.display or tag}", "",
         f"{r['n_flows']:,} flows ({r['n_attack']:,} attack), {r['n_features']} features; view: {r['view']}"
         + (f" ({', '.join(r['suspects_zeroed'])})" if r["suspects_zeroed"] else "") + ".",
         f"{r['n_windows']} attack windows (5-min bins with >= 2 attack flows, gaps up to one bin merged); "
         f"**{r['benign_in_windows']:.1%} of benign flows fall inside them**. Seeds {r['seeds']}; at most "
         f"{r['max_rows']:,} flows per classifier. Timing {r['timing_s']} s.", ""]
    for key, title in (("A_fixed", "A. Benign inside vs. outside the attack windows (fixed features)"),
                       ("A_as_released", "A'. Same, features as released (compare T4 in the audit)")):
        a = r.get(key)
        if not a:
            continue
        o += [f"## {title}", ""]
        if "skipped" in a:
            o += [f"_skipped: {a['skipped']}_", ""]
            continue
        o += ["Gradient boosting, random half split; AUROC 0.5 = no difference. Placebo = the same windows moved "
              "to random attack-free times, hour matched: what ordinary drift gives.", "",
              "| comparison | AUROC mean | min | max | runs | n inside | n control | note |", "|---|---|---|---|---|---|---|---|"]
        for k, name in (("a_all", "(a) all other benign"), ("b_hour_matched", "(b) hour-of-day matched"),
                        ("c_adjacent_hour_matched", "(c) adjacent (+/- 60 min), hour matched"),
                        ("placebo_hour_matched", "placebo windows, hour matched")):
            v = a[k]
            o.append(f"| {name} | {_f(v['auroc_mean'])} | {_f(v['auroc_min'])} | {_f(v['auroc_max'])} | {v['runs']} | "
                     f"{v.get('n_pos') or ''} | {v.get('n_neg') or ''} | {v.get('skipped', '')} |")
        o += ["", f"Specific to the attack windows ((b) minus placebo): **{_f(a['specific_to_windows'])}**", ""]
        if a.get("top_features_hour_matched"):
            o += ["Top single features (AUROC, hour matched): " +
                  ", ".join(f"`{c}` {v}" for c, v in a["top_features_hour_matched"].items()), ""]
    b = r.get("B")
    if b:
        o += ["## B. Benign false-positive rate inside vs. outside the windows", "",
              "Threshold at 1% FPR on benign validation flows. `iforest_benign_only` never sees an attack label: "
              "if it shows the same ratio, the in-window benign traffic is unusual in itself.", ""]
        for how, v in b.items():
            o += [f"### Split: {how}", ""]
            if "skipped" in v:
                o += [f"_skipped: {v['skipped']}_", ""]
                continue
            S = pd.DataFrame(v["summary"])
            cols = ["model", "fpr_out", "fpr_in", "fpr_out_same_hours", "ratio", "ratio_lo", "ratio_hi", "tpr",
                    "n_test_benign_in", "n_test_benign_out"]
            o += [f"Mean over {v['seeds']} seed(s); ratio CI = 95% bootstrap over benign test flows (mean of seeds).", "",
                  S[cols].to_markdown(index=False), ""]
            W = pd.DataFrame(v["per_window"])
            if len(W):
                W = W[W["model"] == "gbdt"].drop(columns="model")
                o += ["Per window (gradient boosting, test flows pooled over seeds, Wilson 95% CI):", "",
                      W.to_markdown(index=False), ""]
    c = r.get("C")
    if c:
        o += ["## C. Counterfactual retraining", "",
              "Same training attacks; benign training flows only inside the windows (IN), only outside (OUT), or at "
              "random (MIX); equal counts. Shared test set and shared benign validation set (threshold at 1% FPR).", ""]
        for how, v in c.items():
            o += [f"### Split: {how}", ""]
            if "skipped" in v:
                o += [f"_skipped: {v['skipped']}_", ""]
                continue
            o += [f"Mean over {v['seeds']} seed(s).", "", pd.DataFrame(v["summary"]).to_markdown(index=False), ""]
    o += ["## Windows", "", pd.DataFrame(r["windows"]).to_markdown(index=False) if r["windows"] else "_none_", ""]
    return "\n".join(o)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dataset")
    ap.add_argument("--seeds", type=int, nargs="+", default=[0, 1, 2])
    ap.add_argument("--max-rows", type=int, default=200_000)
    ap.add_argument("--checks", default="abc", help="any of a, b, c")
    ap.add_argument("--placebo", type=int, default=3, help="placebo window sets per seed")
    ap.add_argument("--merge-gap-bins", type=int, default=1)
    ap.add_argument("--keep-attacks", action="store_true")
    ap.add_argument("--allow-sample", action="store_true", help="sample the release if the cache is missing")
    ap.add_argument("--sample-frac", type=float, default=0.05)
    ap.add_argument("--sample-seed", type=int, default=0)
    a = ap.parse_args()

    spec = get_spec(a.dataset)
    tag = spec.name + ("-allattacks" if a.keep_attacks else "")
    pq, _ = cache_paths(tag, a.sample_frac, a.sample_seed)
    if not pq.exists() and not a.allow_sample:
        sys.exit(f"No cached sample {pq}. Run `scripts/leak_audit.py run {spec.name}"
                 f"{' --keep-attacks' if a.keep_attacks else ''}` first, or pass --allow-sample.")
    la = argparse.Namespace(keep_attacks=a.keep_attacks, sample_frac=a.sample_frac, seed=a.sample_seed, refresh=False)
    df, meta = load_or_sample(la, spec)
    for col in df.columns:
        if str(df[col].dtype) == "string":
            df[col] = df[col].astype(object)
    d = prepare(df, spec)
    del df
    log(f"{len(d.y):,} flows, {int(d.y.sum()):,} attack, {d.X.shape[1]} features")
    r = run_confound(d, seeds=tuple(a.seeds), max_rows=a.max_rows, checks=a.checks, log=log, n_placebo=a.placebo,
                     merge_gap_bins=a.merge_gap_bins)
    if "skipped" in r:
        sys.exit(f"{tag}: {r['skipped']}")
    r["spec"] = {"display": spec.display, "meter": spec.meter}
    r["sample"] = {"frac": a.sample_frac, "seed": a.sample_seed, "keep_attacks": a.keep_attacks}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{tag}.json").write_text(json.dumps(r, indent=1, default=_json))
    md = report(tag, spec, r)
    dst = REPO_ROOT / "results" / "tables" / f"confound-{tag}.md"
    dst.write_text(md)
    log(md)
    log(f"Wrote {dst} and {OUT / f'{tag}.json'}")


if __name__ == "__main__":
    main()
