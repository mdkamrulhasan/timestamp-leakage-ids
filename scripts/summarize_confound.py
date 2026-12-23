"""Cross-dataset schedule-confounding table from results/confound/*.json (confounding figure).

  python scripts/summarize_confound.py
Writes results/tables/confound-matrix.md and results/confound/summary.csv. The CSV is what
<paper repo>/figures/src/fig_confound.py reads (copy it to figures/data/confound-summary.csv).
When both <name>.json and <name>-allattacks.json exist, the -allattacks one is used (more attack flows).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.audit.io import REPO_ROOT, load_registry  # noqa: E402

ORDER = ["bccc-cpacket-cloud-ddos-2024", "bccc-cic-ids2017", "bccc-cpacket-ids-2026", "bccc-aposemat-iot-bot-2024",
         "cse-cic-ids2018-original", "nf-unsw-nb15-v3"]


def _pick(rows, model):
    return next((r for r in rows if r["model"] == model), {})


def _arm(rows, arm):
    return next((r for r in rows if r["arm"] == arm), {})


def row(name: str, r: dict, display: str) -> dict:
    a = r.get("A_fixed", {})
    out = {"dataset": name, "display": display, "leaky_release": bool(r["suspects_zeroed"]),
           "n_windows": r["n_windows"], "benign_in_windows": r["benign_in_windows"],
           "A_all": a.get("a_all", {}).get("auroc_mean"), "A_hour": a.get("b_hour_matched", {}).get("auroc_mean"),
           "A_adjacent": a.get("c_adjacent_hour_matched", {}).get("auroc_mean"),
           "A_placebo": a.get("placebo_hour_matched", {}).get("auroc_mean"),
           "A_specific": a.get("specific_to_windows"),
           "A_hour_as_released": r.get("A_as_released", {}).get("b_hour_matched", {}).get("auroc_mean")}
    for how in ("random", "blocked60min"):
        s = r.get("B", {}).get(how, {}).get("summary", [])
        for m, short in (("gbdt", "gbdt"), ("iforest_benign_only", "if")):
            p = _pick(s, m)
            for k in ("fpr_out", "fpr_in", "fpr_out_same_hours", "ratio", "ratio_lo", "ratio_hi"):
                out[f"B_{how}_{short}_{k}"] = p.get(k)
    for how in ("blocked60min", "random"):
        s = r.get("C", {}).get(how, {}).get("summary", [])
        for arm in ("IN", "OUT", "MIX"):
            p = _arm(s, arm)
            for k in ("auroc_all", "auroc_vs_in", "auroc_vs_out", "tpr_at_val_thr", "fpr_in", "fpr_out"):
                out[f"C_{how}_{arm}_{k}"] = p.get(k)
    return out


def _f(x, nd=2):
    return "-" if x is None or pd.isna(x) else f"{x:.{nd}f}"


def main():
    reg = load_registry()
    files = {f.stem: f for f in (REPO_ROOT / "results" / "confound").glob("*.json")}
    rows = []
    for name in ORDER + sorted(set(k.removesuffix("-allattacks") for k in files) - set(ORDER)):
        f = files.get(f"{name}-allattacks") or files.get(name)
        if f is None:
            continue
        r = json.loads(f.read_text())
        disp = (reg[name].display if name in reg else None) or r.get("spec", {}).get("display") or name
        rows.append(row(f.stem, r, disp))
    if not rows:
        sys.exit("no results/confound/*.json yet: run scripts/confound_check.py <dataset> first")
    m = pd.DataFrame(rows)
    (REPO_ROOT / "results" / "confound").mkdir(parents=True, exist_ok=True)
    m.to_csv(REPO_ROOT / "results" / "confound" / "summary.csv", index=False)
    b, c = "B_blocked60min", "C_blocked60min"
    lines = ["# Schedule confounding across datasets", "",
             "Fixed features (epoch values zeroed where the release leaks). A: AUROC of benign inside vs. outside "
             "the attack windows, hour-of-day matched; placebo = same windows moved to attack-free times; "
             "specific = hour matched minus placebo. B: benign FPR inside / outside the windows at 1% validation "
             "FPR, 60-min blocked split (GBDT; Isolation Forest benign-only in brackets). C: GBDT retrained with "
             "benign only inside (IN) or only outside (OUT) the windows; TPR at 1% FPR and FPR inside the windows.", "",
             "| Dataset | benign in windows | A hour-matched | A placebo | A specific | B FPR out -> in (GBDT) | B ratio GBDT [IF] "
             "| C TPR IN / OUT | C in-window FPR IN / OUT |", "|---|---|---|---|---|---|---|---|---|"]
    for _, x in m.iterrows():
        lines.append(
            f"| {x.display} | {_f(x.benign_in_windows * 100, 1)}% | {_f(x.A_hour)} | {_f(x.A_placebo)} | {_f(x.A_specific)} "
            f"| {_f(x[f'{b}_gbdt_fpr_out'] * 100 if pd.notna(x[f'{b}_gbdt_fpr_out']) else None, 2)}% -> "
            f"{_f(x[f'{b}_gbdt_fpr_in'] * 100 if pd.notna(x[f'{b}_gbdt_fpr_in']) else None, 2)}% "
            f"| {_f(x[f'{b}_gbdt_ratio'], 1)} [{_f(x[f'{b}_if_ratio'], 1)}] "
            f"| {_f(x[f'{c}_IN_tpr_at_val_thr'])} / {_f(x[f'{c}_OUT_tpr_at_val_thr'])} "
            f"| {_f(x[f'{c}_IN_fpr_in'], 3)} / {_f(x[f'{c}_OUT_fpr_in'], 3)} |")
    dst = REPO_ROOT / "results" / "tables" / "confound-matrix.md"
    dst.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    print(f"Wrote {dst} and results/confound/summary.csv")


if __name__ == "__main__":
    main()
