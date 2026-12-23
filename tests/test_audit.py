"""python -m pytest tests/test_audit.py -q   (about a minute)"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.audit.checks import prepare, run_all  # noqa: E402
from src.audit.io import DatasetSpec, read_sample, sample_csv, to_seconds  # noqa: E402
from tests import synth  # noqa: E402


def _audit(tmp_path, leaks):
    d = synth.write(tmp_path / ("leaky" if leaks else "clean"), leaks=leaks)
    spec = DatasetSpec(name="synth", paths=[str(d)])
    df, meta = read_sample(spec, frac=0.5, seed=0, log=lambda *a: None)
    return run_all(prepare(df, spec), max_rows=50_000, seed=0, log=lambda *a: None), meta


@pytest.fixture(scope="module")
def leaky(tmp_path_factory):
    return _audit(tmp_path_factory.mktemp("a"), True)


@pytest.fixture(scope="module")
def clean(tmp_path_factory):
    return _audit(tmp_path_factory.mktemp("b"), False)


def test_sampler_counts_all_rows(tmp_path):
    f = tmp_path / "x.csv"
    pd.DataFrame({"a": range(10_001), "b": 1.5}).to_csv(f, index=False)
    df, n = sample_csv(f, 0.1, 0, block=1 << 10)       # tiny blocks: lines cross block borders
    assert n == 10_001
    assert 800 < len(df) < 1200
    assert (df["a"] == df["row_in_file"]).all()


def test_time_units():
    assert to_seconds(pd.Series([1.5e12, 1.6e12]))[1] == "ms"
    t, how = to_seconds(pd.Series(["2017-07-03 08:00:00", "2017-07-03 09:00:00"]))
    assert how.startswith("date string") and t.iloc[1] - t.iloc[0] == 3600


def test_leaky_flags(leaky):
    r, meta = leaky
    assert sum(f["rows"] for f in meta["files"].values()) == 37_000
    assert r["info"]["label_col"] == "label" and r["info"]["time_col"] == "timestamp"
    assert "src_ip" not in r["T2"]["columns"]
    assert r["T2"]["flag"] == "LEAK" and "fwd_packets_iat_mean" in r["T2"]["columns"]
    assert 0.5 < r["T2"]["flows_on_diagonal"] < 0.7
    assert r["T3"]["flag"] == "LEAK" and "flow_index" in r["T3"]["monotone_columns"]
    assert r["oracle"]["random_split"]["auroc"] > 0.95
    assert r["T4"]["in_window_auroc"]["auroc"] > 0.75


def test_clean_flags(clean):
    r, _ = clean
    assert r["T2"]["flag"] == "clean" and r["T2"]["n_suspect_columns"] == 0
    assert "flow_index" not in r["T3"]["top_rho_benign"]
    # drift column still encodes time: T3 warns via R^2 or rho, T4 sees the schedule
    assert r["oracle"]["random_split"]["auroc"] > 0.95
    assert r["T1"]["columns"][0]["column"] == "timestamp"


def test_skips_macos_junk_archives_and_odd_encodings(tmp_path):
    (tmp_path / "__MACOSX").mkdir()
    (tmp_path / "__MACOSX" / "._a.csv").write_bytes(b"\x00\x05\x16\x07\xa3junk")
    (tmp_path / "._a.csv").write_bytes(b"\x00\x05\x16\x07\xa3junk")
    (tmp_path / "zipped.csv").write_bytes(b"PK\x03\x04rest")
    (tmp_path / "a.csv").write_bytes(b"Label,x\nWeb Attack \x96 XSS,1\nBenign,2\n")
    spec = DatasetSpec(name="t", paths=[str(tmp_path)])
    files, warn = spec.files()
    assert [f.name for f in files] == ["a.csv"]
    assert any("cannot read zipped.csv as a zip" in w for w in warn) and not any("._" in w for w in warn)
    df, _ = read_sample(spec, frac=1.0, log=lambda *a: None)
    assert len(df) == 2


def test_cic_dates_day_first_and_repeated_headers(tmp_path):
    from src.audit.io import detect_time, head_csv, parse_dates
    t, how = to_seconds(pd.Series(["02/03/2018 08:47:38", "28/02/2018 11:22:36", "14/02/2018 10:00:00"]))
    assert "%d/%m/%Y" in how
    assert pd.to_datetime(t.iloc[0], unit="s") == pd.Timestamp("2018-03-02 08:47:38")
    # undecidable sample + explicit config
    t2, _ = to_seconds(pd.Series(["02/03/2018 08:47:38"] * 3), dayfirst=True)
    assert pd.to_datetime(t2.iloc[0], unit="s").month == 3
    assert parse_dates(pd.Series(["2017-07-03 07:56:13.123456"] * 3))[1].startswith("date string %Y-%m-%d")
    f = tmp_path / "Friday-02-03-2018.csv"
    f.write_text("Dst Port,Timestamp,Flow Duration,Label\n80,02/03/2018 08:47:38,5,Benign\n"
                 "Dst Port,Timestamp,Flow Duration,Label\n80,28/02/2018 09:00:00,7,Bot\n")
    h = head_csv(f)
    assert len(h) == 2 and "Label" not in set(h["Label"])
    spec = DatasetSpec(name="t", paths=[str(f)])
    df, meta = read_sample(spec, frac=1.0, log=lambda *a: None)
    assert len(df) == 2 and meta["repeated_headers"] == {f.name: 1}


def test_reads_csv_inside_zip_and_prefers_unzipped_copy(tmp_path):
    import zipfile
    from src.audit.io import ZipMember
    src = synth.make(n_benign=4000, leaks=True)
    d = tmp_path / "CSVs" / "Training"
    d.mkdir(parents=True)
    with zipfile.ZipFile(d / "part001.zip", "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("csv/a.csv", src.iloc[:3000].to_csv(index=False))
        z.writestr("csv/b.csv", src.iloc[3000:].to_csv(index=False))
        z.writestr("__MACOSX/csv/._a.csv", b"\x00\x05\x16\x07")
    (d / "part002.zip").write_bytes(b"PK\x03\x04 truncated split part")
    spec = DatasetSpec(name="t", paths=[str(tmp_path)])
    files, warn = spec.files()
    assert sorted(f.name for f in files) == ["a.csv", "b.csv"] and all(isinstance(f, ZipMember) for f in files)
    assert any("part002.zip" in w and "split" in w for w in warn)
    df, meta = read_sample(spec, frac=1.0, log=lambda *a: None)
    assert len(df) == len(src)
    r = run_all(prepare(df, spec), max_rows=20_000, log=lambda *a: None)
    assert r["T2"]["flag"] == "LEAK"
    (d / "csv").mkdir()
    src.iloc[:3000].to_csv(d / "csv" / "a.csv", index=False)   # unzipped in place: read once, from disk
    files, _ = spec.files()
    assert sorted((f.name, isinstance(f, ZipMember)) for f in files) == [("a.csv", False), ("b.csv", True)]


def test_t1_names_only_capture_time():
    from src.audit.io import time_like_columns
    cols = ["timestamp", "flow_start_milliseconds", "flow_end_milliseconds", "stime", "start_time",
            "delta_start", "mean_packets_delta_time", "handshake_duration", "fwd_packets_iat_mean", "duration"]
    assert time_like_columns(cols) == cols[:5]


def test_stray_1970_timestamps_do_not_flag_every_column(tmp_path):
    df = synth.make(n_benign=8000, leaks=False)
    rng = np.random.default_rng(1)
    df["flow_duration"] = rng.integers(1, 10**8, len(df))          # microseconds, like CICFlowMeter
    df.loc[df.index[:20], "timestamp"] = "1970-01-01 00:00:00.000000"
    d = tmp_path / "d"
    d.mkdir()
    df.to_csv(d / "x.csv", index=False)
    spec = DatasetSpec(name="t", paths=[str(d)])
    sample, _ = read_sample(spec, frac=1.0, log=lambda *a: None)
    data = prepare(sample, spec)
    assert data.info["time_implausible_rows"] == 20
    r = run_all(data, max_rows=20_000, log=lambda *a: None)
    assert r["T2"]["flag"] == "clean" and r["T2"]["suspects"] == []
    assert "r2_benign_time" in r["T3"]["r2_benign_time"]


def test_aposemat_style_flag_column_and_mangled_timestamps(tmp_path):
    rng = np.random.default_rng(0)
    parts = []
    for fname, cls, flag, n in [("Benign_IoT23.csv", "Benign", "Benign", 3000), ("Bots_Gagfyt.csv", "Gafgyt", "Malicious", 1500),
                                ("Mirai_merged.csv", "Mirai", "Malicious", 1500)]:
        t = pd.Timestamp("2018-07-20") + pd.to_timedelta(rng.uniform(0, 5 * 86400, n), unit="s")
        ts = t.strftime("%Y-%m-%d %H:%M:%S.%f").to_series(index=range(n))
        mangled = rng.random(n) < 0.3
        ts[mangled] = [f"{rng.integers(0, 60)}:{rng.integers(0, 60):02d}.{rng.integers(0, 10)}" for _ in range(mangled.sum())]
        df = pd.DataFrame({"timestamp": ts.to_numpy(), "packets_count": rng.poisson(3 + (flag != "Benign"), n),
                           "binary_classification": flag, "sample_classification": cls})
        df.to_csv(tmp_path / fname, index=False)
        parts.append(mangled.sum())
    spec = DatasetSpec(name="t", paths=[str(tmp_path)], label_col="sample_classification", flag_col="binary_classification")
    sample, _ = read_sample(spec, frac=1.0, log=lambda *a: None)
    d = prepare(sample, spec)
    assert d.info["flag_col"] == "binary_classification" and int(d.y.sum()) == 3000
    assert d.info["time_unusable_rows"] == sum(parts)
    assert d.info["time_unusable_by_file"]["Mirai_merged.csv"]["unusable"] == parts[2]
    assert np.nanmax(d.t) < pd.Timestamp("2018-08-01").timestamp()          # no "today" dates
    assert "binary_classification" not in d.X.columns and "sample_classification" not in d.X.columns
    r = run_all(d, max_rows=20_000, log=lambda *a: None)
    assert r["T2"]["flag"] == "clean"


def test_sentinel_found_despite_local_time_offset(tmp_path):
    df = synth.make(n_benign=8000, leaks=True)
    df = df.drop(columns=["flow_index"])
    # timestamp column in local time (UTC-5), sentinel IAT in UTC epoch seconds
    df["timestamp"] = (pd.to_datetime(df["timestamp"]) - pd.Timedelta(hours=5)).dt.strftime("%Y-%m-%d %H:%M:%S.%f")
    d = tmp_path / "d"
    d.mkdir()
    df.to_csv(d / "x.csv", index=False)
    spec = DatasetSpec(name="t", paths=[str(d)])
    sample, _ = read_sample(spec, frac=1.0, log=lambda *a: None)
    r = run_all(prepare(sample, spec), max_rows=20_000, log=lambda *a: None)
    col = r["T2"]["columns"]["fwd_packets_iat_mean"]
    assert r["T2"]["flag"] == "LEAK" and col["clock_offset_h"] == 5.0 and col["share_on_diagonal"] > 0.5


def test_sentinel_found_across_daylight_saving_offsets(tmp_path):
    # Aposemat: winter files are UTC-5, a September file UTC-4; one column offset must not miss either
    df = synth.make(n_benign=8000, leaks=True).drop(columns=["flow_index"])
    ts = pd.to_datetime(df["timestamp"])
    half = np.arange(len(df)) < len(df) * 0.6
    df["timestamp"] = (ts - pd.to_timedelta(np.where(half, 5, 4), unit="h")).dt.strftime("%Y-%m-%d %H:%M:%S.%f")
    d = tmp_path / "d"
    d.mkdir()
    df[half].to_csv(d / "winter.csv", index=False)
    df[~half].to_csv(d / "summer.csv", index=False)
    spec = DatasetSpec(name="t", paths=[str(d)])
    sample, _ = read_sample(spec, frac=1.0, log=lambda *a: None)
    r = run_all(prepare(sample, spec), max_rows=20_000, log=lambda *a: None)
    col = r["T2"]["columns"]["fwd_packets_iat_mean"]
    assert col["clock_offset_h"] == 5.0 and col["clock_offset_h_by_file"] == {"summer.csv": 4.0, "winter.csv": 5.0}
    assert col["share_on_diagonal"] > 0.9 * col["share_in_window"]


def test_cache_name_keeps_fraction_and_seed_and_adopts_old_name(tmp_path, monkeypatch):
    import importlib.util, json
    spec = importlib.util.spec_from_file_location("leak_audit", Path(__file__).resolve().parents[1] / "scripts/leak_audit.py")
    la = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(la)
    monkeypatch.setattr(la, "CACHE", tmp_path)
    pq, mj = la.cache_paths("ds", 0.05, 0)
    assert pq.name == "ds-f0.05-s0.parquet" and mj.name == "ds-f0.05-s0.meta.json"
    assert la.cache_paths("ds", 0.01, 0)[0] != pq          # used to collide as "ds-f0.parquet"
    (tmp_path / "ds-f0.parquet").write_bytes(b"x")
    (tmp_path / "ds-f0.meta.json").write_text(json.dumps({"sample_frac": 0.01, "seed": 0}))
    assert not la.cache_paths("ds", 0.05, 0)[0].exists()   # other fraction: not adopted
    pq, _ = la.cache_paths("ds", 0.01, 0)
    assert pq.exists() and pq.name == "ds-f0.01-s0.parquet"


@pytest.mark.parametrize("label_last", [False, True])
def test_keep_attacks_adds_every_attack_and_same_benign(tmp_path, label_last):
    df = synth.make(n_benign=20000, leaks=False)
    if label_last:
        df = df[[c for c in df.columns if c != "label"] + ["label"]]
    d = tmp_path / "d"
    d.mkdir()
    df.to_csv(d / "x.csv", index=False)
    spec = DatasetSpec(name="t", paths=[str(d)])
    plain, _ = read_sample(spec, frac=0.05, log=lambda *a: None)
    full, meta = read_sample(spec, frac=0.05, log=lambda *a: None, keep_attacks=True)
    ben = lambda x: x["label"].astype(str).str.lower().str.startswith("benign")
    assert meta["keep_attacks"] and (~ben(full)).sum() == (~ben(df)).sum()
    assert set(full.loc[ben(full), "row_in_file"]) == set(plain.loc[ben(plain), "row_in_file"])
