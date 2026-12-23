"""Cross-dataset audit matrix from results/audit/*.json (audit-matrix figure).

  python scripts/summarize_audit.py
Writes results/tables/audit-matrix.md and results/audit/matrix.csv.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.audit.io import REPO_ROOT, load_registry  # noqa: E402
from src.audit.report import matrix_row  # noqa: E402


def main():
    reg = load_registry()
    rows = []
    for f in sorted((REPO_ROOT / "results" / "audit").glob("*.json")):
        if f.stem == "matrix":
            continue
        res = json.loads(f.read_text())
        spec = reg.get(f.stem)
        if spec is None:
            from types import SimpleNamespace
            spec = SimpleNamespace(display=res.get("spec", {}).get("display") or f.stem,
                                   meter=res.get("spec", {}).get("meter", ""))
        rows.append(matrix_row(f.stem, spec, res))
    if not rows:
        sys.exit("no results/audit/*.json yet: run scripts/leak_audit.py run <dataset> first")
    m = pd.DataFrame(rows)
    m.to_csv(REPO_ROOT / "results" / "audit" / "matrix.csv", index=False)
    show = m[["display", "flows_sampled", "t1_missed_by_drop", "t2_epoch_flows", "t3_max_rho", "t3_time_r2",
              "t4_in_window_auroc", "oracle_auroc", "oracle_blocked_auroc", "t5_gap_tpr_10min", "flags"]].copy()
    show["t2_epoch_flows"] = show["t2_epoch_flows"].map(lambda x: f"{x:.2%}")
    show.columns = ["Dataset", "Flows (sample)", "T1 missed by drop list", "T2 epoch flows", "T3 max abs rho",
                    "T3 time R^2 (benign)", "T4 in-window AUROC", "Oracle AUROC", "Oracle AUROC (blocked)",
                    "T5 gap TPR@1%", "Flags"]
    md = ["# Cross-dataset timestamp-leak audit", "",
          "T2: share of flows with a feature equal to their own capture time (+/- 1 h). T3: largest Spearman rho of a "
          "feature with capture time, and R^2 of benign capture time from all features. T4: AUROC of benign flows inside "
          "vs. outside attack windows (hour-of-day matched when possible). Oracle: AUROC of the label from capture "
          "time alone. T5: TPR@1%FPR on a random split minus on a 10-minute-blocked split.", "",
          show.to_markdown(index=False), ""]
    dst = REPO_ROOT / "results" / "tables" / "audit-matrix.md"
    dst.write_text("\n".join(md))
    print("\n".join(md))
    print(f"Wrote {dst}")


if __name__ == "__main__":
    main()
