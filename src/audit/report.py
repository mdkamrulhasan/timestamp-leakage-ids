"""Markdown report for one audited dataset, and the cross-dataset matrix (audit-matrix figure)."""
from __future__ import annotations

import pandas as pd


def _kv(d: dict) -> str:
    return ", ".join(f"{k} {v}" for k, v in d.items() if k in ("auroc", "tpr_1pct", "n_test", "skipped", "blocks"))


def dataset_report(name: str, spec, res: dict, meta: dict) -> str:
    i, t1, t2, t3, t4, t5, orc = (res[k] for k in ("info", "T1", "T2", "T3", "T4", "T5", "oracle"))
    rows_total = sum(f["rows"] for f in meta["files"].values())
    gb = sum(f["bytes"] for f in meta["files"].values()) / 1e9
    o = [f"# Leak audit: {spec.display or name}", "",
         f"Meter: {spec.meter or 'unknown'}. {len(meta['files'])} file(s), {gb:.1f} GB, {rows_total:,} rows; "
         f"sample {meta['sample_frac']:g} (seed {meta['seed']}): **{res['n_flows']:,} flows** "
         f"({res['n_attack']:,} attack), {res['n_features']} numeric features.",
         f"Label column `{i['label_col']}` ({i['label_how']}); capture time `{i['time_col']}` ({i['time_how']}); "
         f"{i['dropped_rows']:,} rows dropped (repeated headers, empty or excluded labels); "
         f"{i.get('time_unusable_rows', 0):,} rows with an unusable timestamp (no date, unparsable or outside "
         f"1995-2035) left out of the time-based checks.", ""]
    if i.get("flag_col"):
        o += [f"Benign vs. attack from `{i['flag_col']}`; class names from `{i['label_col']}`.", ""]
    if i.get("time_unusable_by_file"):
        o += ["Unusable timestamps per file (data quality):", "", "| file | unusable | of |", "|---|---|---|"]
        o += [f"| {f} | {v['unusable']:,} | {v['of']:,} |" for f, v in i["time_unusable_by_file"].items()] + [""]
    for w in meta.get("warnings", []):
        o.append(f"> Warning: {w}")
    o += ["", "## Summary", "",
          "| Channel | Flag | Key number |", "|---|---|---|",
          f"| T1 explicit time | {t1['flag']} | columns: {', '.join(c['column'] for c in t1['columns']) or 'none'}; "
          f"missed by the usual drop list: {', '.join(t1['missed_by_default_drop']) or 'none'} |",
          f"| T2 sentinel | {t2['flag']} | flows with a feature equal to their own capture time: "
          f"{_pct(t2.get('flows_on_diagonal'))} (any epoch value: {_pct(t2['flows_with_epoch_value'])}) |",
          f"| T3 monotone proxy | {t3.get('flag')} | max abs Spearman rho {t3.get('max_abs_rho', 'n/a')}; "
          f"benign time R^2 {_get(t3, 'r2_benign_time', 'r2_benign_time')} |",
          f"| T4 schedule | {t4.get('flag')} | benign in-window AUROC {_get(t4, 'in_window_auroc', 'auroc')} "
          f"(hour-matched {_get(t4, 'in_window_auroc_hour_matched', 'auroc')}) |",
          f"| T5 split | {t5.get('flag')} | random minus 10-min-blocked TPR@1%FPR "
          f"{_get(t5.get('as released', {}), 'gap_10min', 'tpr_1pct')} |",
          f"| Time oracle | {orc.get('flag')} | AUROC from capture time alone {_get(orc, 'random_split', 'auroc')} |", ""]

    o += ["## T1 explicit time columns", ""]
    o += [pd.DataFrame(t1["columns"]).to_markdown(index=False) if t1["columns"] else "_none_", ""]

    o += ["## T2 features holding absolute time", "", f"Window: {t2['window']}.",
          f"- Suspect columns (>= 0.1% of values equal the flow's capture time): {', '.join(t2.get('suspects', [])) or 'none'}",
          f"- Flows on the diagonal: benign {_pct(t2['flows_on_diagonal_benign'])}, attack {_pct(t2['flows_on_diagonal_attack'])}", ""]
    o += [pd.DataFrame(t2["columns"]).T.to_markdown() if t2["columns"] else "_no feature takes epoch-like values_", ""]
    if "strength" in t2:
        o += ["Leak strength (gradient boosting, random half split):", "",
              pd.DataFrame(t2["strength"]).T[["auroc", "tpr_1pct"]].to_markdown(), ""]

    o += ["## T3 monotone proxies", ""]
    if "skipped" in t3:
        o += [f"_skipped: {t3['skipped']}_", ""]
    else:
        o += [f"- Benign capture time from all features: `{t3['r2_benign_time']}`"]
        if t3["r2_benign_time_without_t2"]:
            o += [f"- ... without the T2 columns: `{t3['r2_benign_time_without_t2']}`"]
        o += [f"- File order vs. capture time (Spearman, weighted over files): {t3['file_order_rho']}", "",
              "Top features by |Spearman rho| with capture time (benign flows):", "",
              pd.Series(t3["top_rho_benign"], name="rho").to_frame().to_markdown(), ""]

    o += ["## T4 capture schedule", ""]
    if t4.get("schedule"):
        o += [pd.DataFrame(t4["schedule"]).to_markdown(index=False), ""]
    if "skipped" in t4:
        o += [f"_in-window test skipped: {t4['skipped']}_", ""]
    if "in_window_auroc" in t4:
        o += [f"{t4['attack_bins']} attack bins of {t4['window_min']} min; {_pct(t4['benign_in_windows'])} of benign "
              "flows fall inside them. Classifier, benign inside vs. outside attack windows:", "",
              f"- all benign: {_kv(t4['in_window_auroc'])}",
              f"- hour-of-day matched: {_kv(t4['in_window_auroc_hour_matched'])}", ""]

    o += ["## T5 random vs. time-blocked split (attack vs. benign, gradient boosting)", ""]
    if "skipped" in t5:
        o += [f"_skipped: {t5['skipped']}_", ""]
    else:
        for view in (k for k in t5 if k != "flag"):
            o += [f"**Features {view}**", "", "| Split | AUROC | TPR@1%FPR | test flows | blocks |", "|---|---|---|---|---|"]
            for k, v in t5[view].items():
                if k.startswith("gap"):
                    continue
                o.append(f"| {k} | {v.get('auroc', '')} | {v.get('tpr_1pct', '')} | {v.get('n_test', v.get('skipped', ''))} | {v.get('blocks', '')} |")
            o += [""] + [f"- gap {k[4:]}: {v}" for k, v in t5[view].items() if k.startswith("gap")] + [""]

    o += ["## Time oracle (label from capture time alone)", ""]
    if "skipped" in orc:
        o += [f"_skipped: {orc['skipped']}_", ""]
    else:
        o += [f"- random split: {_kv(orc['random_split'])}", f"- 10-min blocked split: {_kv(orc['blocked_10min'])}",
              f"- hour of day only: {_kv(orc['hour_of_day_only'])}", ""]
        if orc["per_label"]:
            o += ["Per attack label (vs. benign, random split):", "",
                  pd.DataFrame(orc["per_label"]).T.to_markdown(), ""]
    o += [f"_Runtime (s): {res['timing_s']}; sampling {meta.get('sample_seconds', '?')} s._", ""]
    return "\n".join(o)


def _pct(x):
    return "n/a" if x is None else f"{x:.2%}"


def _get(d, k1, k2):
    v = d.get(k1)
    if isinstance(v, dict):
        return v.get(k2, v.get("skipped", "n/a"))
    return "n/a"


def matrix_row(name: str, spec, res: dict) -> dict:
    """One row of the audit matrix, columns as in the audit-matrix figure."""
    t2 = res["T2"]
    t2v = t2["flows_on_diagonal"] if t2.get("flows_on_diagonal") is not None else t2["flows_with_epoch_value"]
    r2 = res["T3"].get("r2_benign_time", {})
    t4 = res["T4"]
    t4v = _num(t4.get("in_window_auroc_hour_matched", {}).get("auroc")) or _num(t4.get("in_window_auroc", {}).get("auroc"))
    return {"dataset": name, "display": spec.display or name, "meter": spec.meter, "flows_sampled": res["n_flows"],
            "t1_missed_by_drop": ";".join(res["T1"]["missed_by_default_drop"]),
            "t2_epoch_flows": t2v, "t3_max_rho": res["T3"].get("max_abs_rho"),
            "t3_time_r2": r2.get("r2_benign_time") if isinstance(r2, dict) else None,
            "t4_in_window_auroc": t4v,
            "oracle_auroc": res["oracle"].get("random_split", {}).get("auroc"),
            "oracle_blocked_auroc": res["oracle"].get("blocked_10min", {}).get("auroc"),
            "t5_gap_tpr_10min": res["T5"].get("as released", {}).get("gap_10min", {}).get("tpr_1pct"),
            "flags": " ".join(f"{k}:{res[k].get('flag')}" for k in ("T2", "T3", "T4", "T5", "oracle"))}


def _num(x):
    return x if isinstance(x, (int, float)) else None
