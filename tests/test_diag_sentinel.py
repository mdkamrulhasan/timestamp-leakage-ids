"""Tests for the LR / k-NN diagnostics on small synthetic data (python -m pytest tests/test_diag_sentinel.py -q)."""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.diag_sentinel import Rows, load_pair, make_view  # noqa: E402
from tests.test_injection_sweep import DS, SENT, _run, synth_ds  # noqa: E402,F401

OUT = ROOT / "results" / "experiments" / "_test_diag"


@pytest.fixture()
def out_dir():
    shutil.rmtree(OUT, ignore_errors=True)
    yield OUT
    shutil.rmtree(OUT, ignore_errors=True)


def test_views_keep_only_what_they_say():
    cols = ["f0", "packet_iat_std", "packets_iat_mean", "fwd_packets_iat_max", "bwd_packets_iat_min"]
    X = np.array([[1, 5, 1.4990e9, 1.4991e9, 0.2],        # sentinel in all + fwd
                  [2, 6, 0.3, 0.4, 1.4992e9],             # sentinel in bwd
                  [3, 7, 0.5, 0.6, 0.7]], np.float32)     # none
    F = X.copy()
    F[F > 1e9] = 0
    # columns of the fixed copy in another order: they must be matched by name
    order = [4, 0, 3, 1, 2]
    pair = {"L": {"X": X}, "F": {"X": F[:, order]}, "columns": cols, "sent": np.array([2, 3, 4]),
            "to_leaky_order": np.argsort(order), "lo": 1.496e9, "hi": 1.502e9}        # before inject.EPOCH_LO
    r = Rows(pair, np.arange(3))
    assert r.flags.tolist() == [[True, True, False], [False, False, True], [False, False, False]]
    view = {v: make_view(v, r, cols, 1.5e9, np.array([1.4995e9], np.float32), 0)[0]
            for v in ("leaky", "fixed", "const", "shuffled", "flags", "only-all", "only-fwd", "only-bwd", "no-iat")}
    assert np.array_equal(view["leaky"], X) and np.array_equal(view["fixed"], F)
    for v, t in (("const", 1.5e9), ("shuffled", 1.4995e9)):
        assert np.array_equal(view[v], np.where(X > 1e9, np.float32(t), X))
    assert view["flags"][:, -3:].tolist() == [[1, 1, 0], [0, 0, 1], [0, 0, 0]]
    assert view["only-all"][0].tolist() == [1, 5, X[0, 2], 0, F[0, 4]] and view["only-all"][1, 4] == 0
    assert view["only-bwd"][1, 4] == X[1, 4] and view["only-bwd"][0, 2] == 0
    assert view["no-iat"].tolist() == [[1], [2], [3]]


def test_runs_match_run_baselines_and_summary(synth_ds, out_dir):  # noqa: F811
    leaky = f"{DS}-leaky"
    ref = out_dir / "ref"
    common = ("--cap-per-label", "1000", "--seeds", "0")
    diag = ("--leaky", leaky, "--fixed", DS, "--folds", "fam_a", "--out", str(out_dir), "--n-jobs", "1",
            "--neighbour-sample", "50", *common)
    _run("scripts/diag_sentinel.py", "lr", *diag)
    _run("scripts/diag_sentinel.py", "knn", *diag)
    for ds in (DS, leaky):
        base = ("--dataset", ds, "--protocol", "family", "--folds", "fam_a", "--out", str(ref / ds), "--scores-out",
                str(ref / "scores" / ds), "--n-jobs", "1", *common)
        _run("scripts/run_baselines.py", "--models", "logreg", *base)
        _run("scripts/run_baselines.py", "--models", "knn", "--transforms", "raw", "slog", "quantile", *base)

    def load(p):
        return json.loads(p.read_text())

    for ds, view in ((DS, "fixed"), (leaky, "leaky")):
        for exp, mine, theirs in (("lr", view, "logreg"),
                                  *(("knn", f"{view}~{t}", f"knn~{t}") for t in ("raw", "slog", "quantile"))):
            a = load(out_dir / exp / "fam_a" / f"{mine}_seed0.json")
            b = load(ref / ds / "family" / "fam_a" / f"{theirs}_seed0.json")
            assert a["tpr_unseen@0.01"] == pytest.approx(b["tpr_unseen@0.01"], abs=1e-9), (exp, mine)
            assert a["auroc"] == pytest.approx(b["auroc"], abs=1e-9)

    d = load(out_dir / "lr" / "fam_a" / "leaky_seed0.json")
    for lab, c in d["diag"]["classes"].items():           # the breakdown is the model's own score and decision
        assert c["logit"] == pytest.approx(d["diag"]["intercept"] + sum(c["groups"].values()), abs=1e-6)
        assert c["flag@0.01"] == pytest.approx(d["by_label"][lab]["flag@0.01"], abs=2e-3)
    k = load(out_dir / "knn" / "fam_a" / "leaky~raw_seed0.json")["diag"]["benign"]
    assert k["same_sentinel_pattern"] > 0.9 and k["median_hours_to_neighbours"] is not None
    _run("scripts/summarize_diag_sentinel.py", "--root", str(out_dir))
    text = (out_dir / "summary.md").read_text()
    assert "Neighbours of the test flows" in text and "attack-a1 (held out)" in text and len(SENT) == 18


def test_knn_scores_reads_saved_runs(synth_ds, out_dir):  # noqa: F811
    for ds in (DS, f"{DS}-leaky"):
        _run("scripts/run_baselines.py", "--dataset", ds, "--protocol", "family", "--folds", "fam_a", "--models", "knn",
             "--transforms", "raw", "--seeds", "0", "--cap-per-label", "1000", "--n-jobs", "1",
             "--out", str(out_dir / "raw" / ds), "--scores-out", str(out_dir / "scores" / ds))
    _run("scripts/diag_knn_scores.py", "--dataset", DS, "--fold", "fam_a", "--scores", str(out_dir / "scores"),
         "--out", str(out_dir))
    got = json.loads((out_dir / "knn-scores.json").read_text())
    assert set(got) == {"fixed raw", "leaky raw"}
    for name, ds in (("fixed raw", DS), ("leaky raw", f"{DS}-leaky")):
        ref = json.loads((out_dir / "raw" / ds / "family" / "fam_a" / "knn~raw_seed0.json").read_text())
        r = got[name][0]
        assert r["tpr"]["0.01"] == pytest.approx(ref["tpr_unseen@0.01"], abs=1e-6)
        assert list(r["tpr"].values()) == sorted(r["tpr"].values())
        assert 0 < r["near_attack_all_benign"] < 0.2            # 1.5 h of attack windows in 40 h of benign traffic
