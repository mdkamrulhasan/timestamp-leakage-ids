"""Where do the epoch values in a dataset's IAT columns come from? Compares them with each flow's own
timestamp, per source file, using the cached audit sample (run `leak_audit.py run <name>` first).

    python scripts/diag_epoch_offset.py bccc-aposemat-iot-bot-2024
"""
import glob
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pandas as pd  # noqa: E402
from src.audit.io import REPO_ROOT, get_spec, detect_time  # noqa: E402
name = sys.argv[1] if len(sys.argv) > 1 else "bccc-aposemat-iot-bot-2024"
d = REPO_ROOT / "data/processed/audit"
hits = sorted(glob.glob(str(d / f"{name}-f*.parquet")))
print("cache:", hits)
if not hits:
    sys.exit(f"no cache for {name} in {d}; there: {sorted(p.name for p in d.glob('*'))}")
df = pd.read_parquet(hits[0]).sample(frac=1.0, random_state=0).head(300_000)
tc, t, how = detect_time(df, get_spec(name))
print("time column:", tc, how, "| usable:", round(t.notna().mean(), 3))
iat = [c for c in df.columns if "iat" in c]
v = df[iat].apply(pd.to_numeric, errors="coerce")
ep = v.where((v >= 7.9e8) & (v <= 2.06e9))
e = ep.max(axis=1)                      # epoch value held by the flow, if any
print("flows with epoch IAT:", round(e.notna().mean(), 3), "| cols:", [c for c in iat if ep[c].notna().any()])
ts = lambda s: pd.to_datetime(s, unit="s").dt.strftime("%Y-%m-%d %H:%M")
g = pd.DataFrame({"file": df["source_file"], "t": t, "e": e})
out = g.groupby("file").agg(n=("e", "size"), epoch_share=("e", lambda x: round(x.notna().mean(), 3)),
                            t_min=("t", "min"), t_max=("t", "max"), e_min=("e", "min"), e_max=("e", "max"))
for c in ["t_min", "t_max", "e_min", "e_max"]:
    out[c] = ts(out[c])
pd.set_option("display.width", 250); pd.set_option("display.max_columns", 20)
print(out)
m = g.e.notna() & g.t.notna()
h = ((g.e - g.t) / 3600)[m]
print("\nepoch IAT minus flow timestamp, hours:")
print(h.groupby(g.file[m]).describe(percentiles=[.01, .25, .5, .75, .99]).round(2))
print("\nper-flow corr(e, t):", round(g.e[m].corr(g.t[m]), 4))
print("\nsample pairs (flow timestamp t, epoch IAT value e):")
print(pd.DataFrame({"t": ts(g.t[m]), "e": ts(g.e[m])}).head(10).to_string())
