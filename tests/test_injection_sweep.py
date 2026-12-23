"""Injection and transform-sweep smoke tests on a small synthetic dataset (python -m pytest tests/test_injection_sweep.py -q).

The synthetic data mimics Cloud-DDoS-2024's structure: benign flows span the whole capture, each attack label
runs in its own time window, and the 18 sentinel IAT columns exist. One attack family ("late") is captured
after all others, for the `--overlap after` case.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.data.features import save_feature_cache  # noqa: E402
from src.data.inject import eligible_rows, inject, injection_mask, sentinel_columns  # noqa: E402
from src.data.splits import group_holdout_splits, random_split, save_split  # noqa: E402

DS = "_synth-e5e6"
SENT = [f"{p}{s}_iat_{st}" for p, s in (("", "packets"), ("fwd_", "packets"), ("bwd_", "packets"))
        for st in ("mean", "max", "min", "total", "median", "mode")]
LABELS = {"attack-a1": ("fam_a", 1.0), "attack-a2": ("fam_a", 2.0), "attack-b1": ("fam_b", 3.0),
          "attack-b2": ("fam_b", 4.0), "attack-late": ("late", 30.0)}     # hours after capture start


def _make(n_benign=3000, n_attack=400, seed=0):
    rng = np.random.default_rng(seed)
    t_start = 1.70e9
    rows = []
    for i in range(n_benign):
        rows.append(("benign", "benign", t_start + rng.uniform(0, 40) * 3600))
    for lab, (fam, h) in LABELS.items():
        for i in range(n_attack):
            rows.append((lab, fam, t_start + (h + rng.uniform(0, 0.5)) * 3600))
    df = pd.DataFrame(rows, columns=["label", "family", "ts"])
    df["is_attack"] = (df["label"] != "benign").astype(np.int8)
    df["coarse_label"] = np.where(df["is_attack"] == 1, "attack", "benign")
    df["source_file"] = "synth.csv"
    # weak genuine signal so detectors are not perfect: attacks shift a few features a little
    for j in range(10):
        df[f"f{j}"] = rng.normal(0, 1, len(df)) + 0.6 * df["is_attack"] * (j < 3)
    for c in SENT:
        df[c] = rng.exponential(0.01, len(df)).astype(np.float32)
    return df


@pytest.fixture(scope="module")
def synth_ds():
    df = _make()
    proc, splits = ROOT / "data" / "processed" / DS, ROOT / "data" / "splits" / DS
    for d in (proc, splits):
        shutil.rmtree(d, ignore_errors=True)
    save_feature_cache(df.drop(columns=["ts"]), [], proc)
    np.save(proc / "timestamp.npy", df["ts"].to_numpy(np.float64))
    # leaky twin: same rows, epoch value written into the sentinel columns of 60% of flows
    leaky = df.copy()
    m = np.random.default_rng(1).random(len(df)) < 0.6
    stamp = (leaky.loc[m, "ts"].to_numpy() + 18000.0).astype(np.float32)   # constant clock offset, as in the data
    for c in SENT:
        leaky.loc[m, c] = stamp
    save_feature_cache(leaky.drop(columns=["ts"]), [], ROOT / "data" / "processed" / f"{DS}-leaky")
    base = {"dataset": DS}
    save_split(random_split(df, 42, 0.2, 0.1), splits / "random", base)
    for g, sp in group_holdout_splits(df, "family", 42, 0.2, 0.1, 0.2).items():
        save_split(sp, splits / "family" / g, base)
    for d in (ROOT / "data" / "splits" / f"{DS}-leaky",):
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(splits, d)
    yield df
    for d in (proc, splits, ROOT / "data" / "processed" / f"{DS}-leaky", ROOT / "data" / "splits" / f"{DS}-leaky",
              ROOT / "results" / "experiments" / "_test"):
        shutil.rmtree(d, ignore_errors=True)


def test_sentinel_columns_match_the_18_audit_columns():
    real = ["packets_iat_mean", "packet_iat_std", "packet_iat_max", "packet_iat_min", "packet_iat_total",
            "packets_iat_median", "packets_iat_skewness", "packets_iat_cov", "packets_iat_mode",
            "fwd_packets_iat_mean", "fwd_packets_iat_max", "fwd_packets_iat_min", "fwd_packets_iat_total",
            "fwd_packets_iat_median", "fwd_packets_iat_mode", "fwd_packets_iat_variance",
            "bwd_packets_iat_mean", "bwd_packets_iat_max", "bwd_packets_iat_min", "bwd_packets_iat_total",
            "bwd_packets_iat_median", "bwd_packets_iat_mode", "mean_packets_delta_time"]
    got = [real[i] for i in sentinel_columns(real)]
    assert len(got) == 18 and not any(s in c for c in got for s in ("std", "skew", "cov", "var", "delta"))


def test_injection_mask_is_nested_and_exact():
    m1, m5 = injection_mask(10_000, 0.01, 0), injection_mask(10_000, 0.05, 0)
    assert m1.sum() == 100 and m5.sum() == 500 and not (m1 & ~m5).any()
    elig = np.zeros(10_000, bool)
    elig[:3000] = True
    m = injection_mask(10_000, 0.5, 0, eligible=elig)          # capped at the eligible rows
    assert m.sum() == 3000 and not m[3000:].any()


def test_inject_writes_timestamp_or_release_values():
    X = np.zeros((6, 4), np.float32)
    ts = np.arange(6) * 1000.0 + 1.7e9
    rows, mask, cols = np.array([5, 1, 3]), np.zeros(6, bool), np.array([1, 3])
    mask[[1, 5]] = True
    Xr = X[rows].copy()
    assert inject(Xr, rows, mask, cols, mode="synthetic", ts=ts) == 2
    assert Xr[0, 1] == np.float32(ts[5]) and Xr[1, 3] == np.float32(ts[1]) and Xr[2].sum() == 0 and Xr[0, 0] == 0
    XL = np.arange(24, dtype=np.float32).reshape(6, 4)
    Xr = X[rows].copy()
    inject(Xr, rows, mask, cols, mode="replay", X_leaky=XL, leaky_cols=np.array([0, 2]))
    assert Xr[0, 1] == XL[5, 0] and Xr[1, 3] == XL[1, 2] and Xr[2].sum() == 0
    assert eligible_rows(np.full((3, 4), 1.7e9), cols).all()


def _run(*args):
    r = subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-3000:]
    return r.stdout


def _load(d: Path) -> dict:
    return {p.stem: json.loads(p.read_text()) for p in d.glob("*.json")}


def test_e5_synthetic_injection_inflates_random_split(synth_ds):
    out = ROOT / "results" / "experiments" / "_test" / "e5"
    _run("scripts/run_injection.py", "--dataset", DS, "--protocol", "random", "--rates", "0", "0.5", "1",
         "--models", "xgb", "--seeds", "0", "--out", str(out))
    res = _load(out / "synthetic-inside" / "random" / "all")
    assert set(res) == {"xgb_p0_seed0", "xgb_p50_seed0", "xgb_p100_seed0"}
    assert res["xgb_p0_seed0"]["n_injected"]["train"] == 0
    assert res["xgb_p100_seed0"]["rate_realized"] == 1.0
    # each attack has its own 30-min window: with every flow stamped, XGBoost separates them by time alone
    assert res["xgb_p100_seed0"]["tpr@0.01"] > res["xgb_p0_seed0"]["tpr@0.01"] + 0.2
    # resumable: a second call skips everything
    assert "skip" in _run("scripts/run_injection.py", "--dataset", DS, "--protocol", "random", "--rates", "0",
                          "--models", "xgb", "--seeds", "0", "--out", str(out))


def test_e5_replay_and_after(synth_ds):
    out = ROOT / "results" / "experiments" / "_test" / "e5"
    log = _run("scripts/run_injection.py", "--dataset", DS, "--protocol", "family", "--mode", "replay",
               "--overlap", "after", "--rates", "0", "0.3", "0.9", "--models", "logreg", "--seeds", "0",
               "--out", str(out))
    assert "skip fam_a" in log                          # nothing is captured before the first family
    res = _load(out / "replay-after" / "family" / "late")
    r = res["logreg_p90_seed0"]
    assert r["rate_realized"] == pytest.approx(0.6, abs=0.03)   # capped at the release's sentinel share
    assert r["t_after"] is not None and r["n_injected"]["train"] > 0


@pytest.mark.parametrize("models", [["logreg", "lgbm", "knn"]])
def test_e6_transform_sweep(synth_ds, models):
    out = ROOT / "results" / "experiments" / "_test" / "e6"
    _run("scripts/run_baselines.py", "--dataset", f"{DS}-leaky", "--protocol", "family", "--folds", "fam_b",
         "--models", *models, "--transforms", "raw", "slog", "quantile", "--seeds", "0",
         "--out", str(out / "raw" / f"{DS}-leaky"), "--scores-out", str(out / "scores"))
    _run("scripts/run_baselines.py", "--dataset", DS, "--protocol", "family", "--folds", "fam_b",
         "--models", "logreg", "--transforms", "raw", "quantile", "--seeds", "0",
         "--out", str(out / "raw" / DS), "--scores-out", str(out / "scores"))
    res = _load(out / "raw" / f"{DS}-leaky" / "family" / "fam_b")
    assert set(res) == {f"{m}~{t}_seed0" for m in models for t in ("raw", "slog", "quantile")}
    assert all(r["transform"] in ("raw", "slog", "quantile") for r in res.values())
    # relative --out/--scores-out (as the sbatch scripts pass them) with finished runs: skipped, no crash
    rel = out.relative_to(ROOT)
    log = _run("scripts/run_baselines.py", "--dataset", f"{DS}-leaky", "--protocol", "family", "--folds", "fam_b",
               "--models", *models, "--transforms", "raw", "--seeds", "0",
               "--out", str(rel / "raw" / f"{DS}-leaky"), "--scores-out", str(rel / "scores"))
    assert log.count("skip") == len(models)


def test_e6_ftt_cpu(synth_ds):
    pytest.importorskip("torch")
    out = ROOT / "results" / "experiments" / "_test" / "e6"
    _run("scripts/run_baselines.py", "--dataset", DS, "--protocol", "random", "--models", "ftt", "mlp",
         "--transforms", "quantile", "--seeds", "0", "--out", str(out / "raw" / DS),
         "--scores-out", str(out / "scores"))
    r = _load(out / "raw" / DS / "random" / "all")["ftt~quantile_seed0"]
    assert r["epochs_run"] >= 1 and 0.5 < r["auroc"] <= 1.0


def test_summary_tables_and_figures(synth_ds):
    t = ROOT / "results" / "experiments" / "_test"
    _run("scripts/summarize_injection_sweep.py", "--e5-root", str(t / "e5"), "--e6-root", str(t / "e6" / "raw"),
         "--out-dir", str(t / "summary"))
    for f in ("tables/injection.md", "tables/transform-sweep.md", "figures/fig-injection.pdf",
              "figures/fig-transform-sweep.png", "experiments/injection.csv", "experiments/sweep.csv"):
        assert (t / "summary" / f).exists(), f
    md = (t / "summary" / "tables" / "transform-sweep.md").read_text()
    assert "LR / quantile" in md and "gain" in md
    shutil.copytree(t / "summary", Path("/tmp/e5e6-summary"), dirs_exist_ok=True)   # for a look by hand
