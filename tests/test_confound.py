"""python -m pytest tests/test_confound.py -q   (about half a minute)"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.audit.checks import prepare  # noqa: E402
from src.audit.confound import attack_windows, run_confound, window_index  # noqa: E402
from src.audit.io import DatasetSpec, read_sample  # noqa: E402
from tests import synth  # noqa: E402


def _run(tmp_path, df, name):
    d = tmp_path / name
    d.mkdir()
    df.to_csv(d / "part0.csv", index=False)
    spec = DatasetSpec(name=name, paths=[str(d)])
    s, _ = read_sample(spec, frac=0.5, seed=0, log=lambda *a: None)
    return run_confound(prepare(s, spec), seeds=(0,), max_rows=20_000, log=lambda *a: None, n_placebo=2)


def _side_effect(df):
    """Benign flows captured while an attack runs get more packets (an attack side effect)."""
    t = pd.to_datetime(df["timestamp"]).astype("int64") / 1e9
    att = df["label"] != "BENIGN"
    lo_hi = [(t[df.label == lab].min(), t[df.label == lab].max()) for lab in df.loc[att, "label"].unique()]
    inside = np.zeros(len(df), bool)
    for lo, hi in lo_hi:
        inside |= (t >= lo).to_numpy() & (t <= hi).to_numpy()
    df = df.copy()
    df.loc[inside & ~att.to_numpy(), "packets_count"] += 25
    return df


@pytest.fixture(scope="module")
def res(tmp_path_factory):
    tp = tmp_path_factory.mktemp("c")
    clean = synth.make(leaks=False)
    return {"clean": _run(tp, clean, "clean"), "side": _run(tp, _side_effect(clean), "side"),
            "leaky": _run(tp, synth.make(leaks=True), "leaky")}


def test_windows_found():
    t = np.r_[np.arange(0, 3600, 10.0), np.arange(7200, 7800, 10.0)]
    y = np.r_[np.zeros(360, int), np.ones(60, int)]
    w = attack_windows(t, y, np.where(y == 1, "x", "benign"))
    assert len(w) == 1 and w.start[0] == 7200 and w.end[0] == 7800 and w.label[0] == "x"
    assert (window_index(t, w) >= 0).sum() == 60


def test_clean_no_confound(res):
    a = res["clean"]["A_fixed"]
    assert res["clean"]["n_windows"] == 3 and not res["clean"]["suspects_zeroed"]
    assert a["b_hour_matched"]["auroc_mean"] < 0.6
    assert abs(a["specific_to_windows"]) < 0.1


def test_side_effect_detected(res):
    r = res["side"]
    a = r["A_fixed"]
    assert a["b_hour_matched"]["auroc_mean"] > 0.8 and a["specific_to_windows"] > 0.25
    assert "packets_count" in list(a["top_features_hour_matched"])[:1]
    iso = next(x for x in r["B"]["random"]["summary"] if x["model"] == "iforest_benign_only")
    assert iso["fpr_in"] > 3 * iso["fpr_out"]
    c = {x["arm"]: x for x in r["C"]["random"]["summary"]}
    assert c["OUT"]["fpr_in"] > c["IN"]["fpr_in"]       # never saw in-window benign -> flags it


def test_fix_applied_before_checks(res):
    assert res["leaky"]["suspects_zeroed"] == ["fwd_packets_iat_mean"]
    assert "A_as_released" in res["leaky"]
