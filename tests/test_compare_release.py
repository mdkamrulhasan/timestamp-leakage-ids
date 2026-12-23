"""compare_release.py with repeated keys on both sides (the cluster runs failed with 'Item wrong length')."""
import json
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]


def flows(n, start, proto="TCP", seed=0):
    rng = np.random.default_rng(seed)
    ts = pd.Timestamp(start) + pd.to_timedelta(np.arange(n) * 7, unit="s")
    one = rng.random(n) < 0.4
    epoch = ts.tz_localize("America/Toronto").tz_convert("UTC").tz_localize(None)
    epoch = ((epoch - pd.Timestamp("1970-01-01")).total_seconds()).to_numpy()
    d = pd.DataFrame({"timestamp": ts.strftime("%Y-%m-%d %H:%M:%S.%f"), "src_ip": "192.168.10.5",
                      "src_port": 40000 + np.arange(n), "dst_ip": "192.168.10.50", "dst_port": 80, "protocol": proto,
                      "packets_count": np.where(one, 1, 5), "fwd_packets_count": np.where(one, 1, 3),
                      "bwd_packets_count": np.where(one, 0, 2), "ack_flag_counts": 1,
                      "packets_IAT_mean": np.where(one, epoch, 0.01), "fwd_packets_IAT_mean": np.where(one, epoch, 0.02)})
    return d


def test_duplicate_keys_both_sides(tmp_path):
    ours = flows(200, "2017-07-07 08:00:00")
    ours = pd.concat([ours, ours.iloc[[3, 10, 10]]])                 # repeated keys in our output
    rel = flows(200, "2017-07-07 08:00:00")
    rel["label"] = np.where(np.arange(200) < 100, "Benign", "Port_Scan")
    udp = flows(50, "2017-07-07 08:00:03", proto="UDP", seed=1)
    udp["src_port"] += 1000
    udp["label"] = "Benign"
    rel = pd.concat([rel, rel.iloc[[5, 5]], udp])                     # repeated keys in the release
    (tmp_path / "ours").mkdir()
    (tmp_path / "rel").mkdir()
    ours.to_csv(tmp_path / "ours" / "x.csv", index=False)
    rel.to_csv(tmp_path / "rel" / "friday.csv", index=False)
    out = tmp_path / "cmp"
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "compare_release.py"), "--ours", str(tmp_path / "ours"),
                        "--release", str(tmp_path / "rel"), "--edge", "0", "--out", str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    res = json.loads(out.with_suffix(".json").read_text())
    assert res["ours_duplicate_keys"] == 3 and res["release_duplicate_keys_dropped"] == 2
    assert res["matched"] == 200                                       # not inflated by the repeats
    assert res["share_ours_matched"] == 1.0
    assert res["release_unmatched_by_protocol"]["UDP"]["n"] == 50
    lab = res["matched_leak_by_release_label"]
    assert lab["Benign"]["n"] == 100 and lab["Port_Scan"]["n"] == 100
    assert lab["Benign"]["ours_epoch"] == lab["Benign"]["release_epoch"]
