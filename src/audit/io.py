"""Dataset registry, fast row sampling and column detection for the cross-dataset leak audit.

Sampling works on raw text lines: each data line of each CSV is kept with probability `frac`, and only the
kept lines are parsed. A 35 GB file is therefore read once at disk speed and parsed at 5% of the cost.
(Assumes no quoted newlines inside fields, which holds for flow-meter CSVs.)
"""
from __future__ import annotations

import io
import os
import re
import zipfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from types import SimpleNamespace
from pathlib import Path

import numpy as np
import pandas as pd
import yaml

from src.data.load import normalize_name

REPO_ROOT = Path(__file__).resolve().parents[2]
REGISTRY = REPO_ROOT / "configs" / "audit" / "datasets.yaml"

# Normalized column names, in order of preference.
LABEL_CANDIDATES = ["activity", "attack", "attack_cat", "attack_type", "label", "class", "category",
                    "traffic_type", "type", "detailed_label", "tag", "sample_classification",
                    "binary_classification"]
# 0/1 or benign/attack columns that, when present next to a class column, decide benign vs. attack.
FLAG_CANDIDATES = ["binary_classification", "label"]
TIME_CANDIDATES = ["timestamp", "flow_start_milliseconds", "flow_start", "start_time", "stime", "first_seen",
                   "ts", "date_time", "datetime", "time", "flow_end_milliseconds", "ltime", "end_time"]
# Columns that name an explicit capture time (channel T1). IAT and duration columns do not match.
# Only names that state a capture time: "*_delta_time" (gaps between packets) and "delta_start" do not match;
# T2 scans those like any other feature.
TIME_NAME = (r"timestamp|datetime|(^|_)date($|_)|(^|_)ts$|^time$|^[sl]time$|first_seen|last_seen|"
             r"^(flow_)?(start|end)(_time|_timestamp|_milliseconds|_ms|_msec|_sec|_seconds|_us)?$|"
             r"^(start|end)_?time$")
# The drop list most papers apply (and our earlier configs used): what survives it is not "cleaned".
DEFAULT_DROP = r"timestamp|^time$|date"
IDENTITY = (r"(^|_)(src|dst|source|destination)_?(ip|port|addr|address|mac)$|flow_?id$|^id$|(^|_)ip$|^unnamed|"
            r"(^|_)vni$|vxlan_id|^dataset$|^row_in_file$|^source_file$")
BENIGN_NUMERIC = {"0", "0.0"}


@dataclass(frozen=True)
class ZipMember:
    """A CSV inside a zip archive, read in place (no unzip needed). Quacks like a Path where the audit needs it."""
    zip_path: Path
    member: str
    size: int

    @property
    def name(self) -> str:
        return Path(self.member).name

    @property
    def parts(self):
        return self.zip_path.parts + Path(self.member).parts

    def resolve(self):
        return self

    def stat(self):
        return SimpleNamespace(st_size=self.size)

    def __str__(self) -> str:
        return f"{self.zip_path}::{self.member}"


_ZIPS: dict[Path, zipfile.ZipFile] = {}


def _zip(path: Path) -> zipfile.ZipFile:
    """Open each archive once: re-reading the central directory of a zip with thousands of members per
    member would cost O(members^2). Only the most recent archive is kept open."""
    if path not in _ZIPS:
        for z in _ZIPS.values():
            z.close()
        _ZIPS.clear()
        _ZIPS[path] = zipfile.ZipFile(path)
    return _ZIPS[path]


@contextmanager
def open_bytes(f):
    """Binary stream of a plain CSV or of a CSV inside a zip."""
    if isinstance(f, ZipMember):
        with _zip(f.zip_path).open(f.member) as fh:
            yield fh
    else:
        with open(f, "rb") as fh:
            yield fh


def zip_members(zpath: Path) -> tuple[list[ZipMember], str | None]:
    """CSV members of a zip, or a reason why it cannot be read in place."""
    try:
        with zipfile.ZipFile(zpath) as z:
            return [ZipMember(zpath, i.filename, i.file_size) for i in z.infolist()
                    if i.filename.lower().endswith(".csv") and not is_os_junk(Path(i.filename))], None
    except (zipfile.BadZipFile, OSError) as e:
        return [], (f"cannot read {zpath.name} as a zip ({e}); if it is one part of a split archive, "
                    "join the parts first (zip -s 0 first.zip --out whole.zip) or unpack with 7z")
    except NotImplementedError as e:          # e.g. deflate64 / LZMA compression
        return [], f"cannot read {zpath.name} in place ({e}); unzip it"


@dataclass
class DatasetSpec:
    name: str
    paths: list[str]
    display: str = ""
    meter: str = ""
    glob: str = "**/*.csv"
    exclude: str = ""
    label_col: str | None = None
    flag_col: str | None = None             # benign/attack column (default: detected from FLAG_CANDIDATES)
    time_col: str | None = None
    time_unit: str | None = None
    dayfirst: bool | None = None          # None = infer from the values
    benign: list[str] = field(default_factory=lambda: ["benign", "normal", "background"])
    drop_labels: list[str] = field(default_factory=lambda: ["suspicious"])
    label_from_file: bool = False
    data_root: str = ""

    def files(self) -> tuple[list[Path], list[str]]:
        """CSV files of this dataset (deduplicated) and warnings for paths that do not exist.
        A path starting with "?" is optional: it is used when present and not reported when missing."""
        out, warn, seen = [], [], set()
        rx = re.compile(self.exclude) if self.exclude else None
        for p in self.paths:
            optional = p.startswith("?")
            raw = p.lstrip("?")
            p = os.path.expandvars(raw)
            if "$" in p or not p:
                var = re.search(r"\$\{?(\w+)", raw)
                warn.append(f"set {var.group(1) if var else raw} (e.g. in ~/.lzd_env) to the dataset's CSV path")
                continue
            path = Path(p) if Path(p).is_absolute() else Path(self.data_root) / p
            if path.is_dir():
                cand = sorted(path.glob(self.glob)) + sorted(path.rglob("*.zip"))
            elif path.is_file():
                cand = [path]
            else:
                if not optional:
                    warn.append(f"path not found: {path}")
                continue
            zips = []
            for f in cand:
                r = f.resolve()
                if r in seen or (rx and rx.search(f.name)) or is_os_junk(f):
                    continue
                kind = sniff(f)
                if kind == "zip archive":
                    zips.append(f)
                    continue
                if kind != "text":
                    warn.append(f"skipped {f}: {kind}, not a plain CSV (unpack it first)")
                    continue
                seen.add(r)
                out.append(f)
            for z in zips:
                seen.add(z.resolve())
                members, err = zip_members(z)
                if err:
                    warn.append(err)
                for m in members:                 # a copy unzipped in place (next to the zip) wins
                    if (z.parent / m.member).resolve() not in seen and not (rx and rx.search(m.name)):
                        out.append(m)
        return out, warn

    def roots(self) -> list[Path]:
        """Existing folders/files named by `paths`."""
        out = []
        for p in self.paths:
            p = os.path.expandvars(p.lstrip("?"))
            if "$" in p or not p:
                continue
            path = Path(p) if Path(p).is_absolute() else Path(self.data_root) / p
            if path.exists():
                out.append(path)
        return out


def load_registry(path: Path = REGISTRY) -> dict[str, DatasetSpec]:
    cfg = yaml.safe_load(Path(path).read_text())
    root = os.environ.get("LZD_DATA_ROOT", cfg.get("data_root", ""))
    d = cfg.get("defaults", {})
    out = {}
    for name, spec in cfg["datasets"].items():
        merged = {**d, **spec}
        known = {k: v for k, v in merged.items() if k in DatasetSpec.__dataclass_fields__}
        out[name] = DatasetSpec(name=name, data_root=root, **known)
    return out


def get_spec(name_or_path: str, **overrides) -> DatasetSpec:
    """A registry entry by name, or an ad-hoc spec for a file/folder path (name = folder or file stem)."""
    reg = load_registry()
    if name_or_path in reg:
        spec = reg[name_or_path]
    else:
        p = Path(name_or_path)
        if not p.exists():
            raise SystemExit(f"{name_or_path!r} is neither a dataset in {REGISTRY.name} ({', '.join(reg)}) "
                             "nor an existing path")
        d = yaml.safe_load(REGISTRY.read_text()).get("defaults", {})
        spec = DatasetSpec(name=normalize_name(p.stem).replace("_", "-"), paths=[str(p.resolve())],
                           **{k: v for k, v in d.items() if k in DatasetSpec.__dataclass_fields__})
    for k, v in overrides.items():
        if v is not None:
            setattr(spec, k, v)
    return spec


# ---------------------------------------------------------------- reading
# Latin-1 never fails to decode and leaves ASCII unchanged. Original CIC CSVs hold cp1252 bytes in labels
# (e.g. 0x96 in "Web Attack \x96 Brute Force"), which UTF-8 rejects.
ENCODING = "latin-1"
MAGIC = {b"PK\x03\x04": "zip archive", b"\x1f\x8b": "gzip file", b"7z\xbc\xaf": "7z archive",
         b"BZh": "bzip2 file", b"\xfd7zXZ": "xz file", b"PAR1": "parquet file"}


def is_os_junk(f: Path) -> bool:
    """macOS zip leftovers: __MACOSX/ folders and AppleDouble `._name.csv` resource forks."""
    return f.name.startswith("._") or "__MACOSX" in f.parts or f.name == ".DS_Store"


def sniff(path: Path) -> str:
    """'text' for a plain CSV, else what the file is (archives are often saved with a .csv name)."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError as e:
        return f"unreadable ({e})"
    for m, kind in MAGIC.items():
        if head.startswith(m):
            return kind
    if b"\x00" in head:
        return "binary file"
    return "text"


def _parse(header: bytes, lines: list[bytes]) -> pd.DataFrame:
    return pd.read_csv(io.BytesIO(header + b"\n" + b"\n".join(lines) + b"\n"), low_memory=False,
                       skipinitialspace=True, encoding=ENCODING)


class AttackFilter:
    """Says from the raw bytes of a CSV line whether its label is an attack, without parsing the line.
    Used to keep every attack flow while sampling benign ones (rare attacks, e.g. cPacket-IDS-2026)."""

    def __init__(self, spec: "DatasetSpec"):
        self.cols = [c for c in ([spec.flag_col, spec.label_col] if spec.label_col or spec.flag_col else [])
                     if c] + FLAG_CANDIDATES + LABEL_CANDIDATES
        self.benign = tuple(b.lower().encode() for b in spec.benign)
        self.skip = tuple(b.lower().encode() for b in spec.drop_labels) + tuple(x.encode() for x in BENIGN_NUMERIC)

    def for_header(self, header: bytes):
        names = [normalize_name(h) for h in header.decode(ENCODING).split(",")]
        idx = next((names.index(normalize_name(c)) for c in self.cols if normalize_name(c) in names), None)
        if idx is None:
            return None
        last = idx == len(names) - 1

        def is_attack(ln: bytes) -> bool:
            parts = ln.rsplit(b",", 1) if last else ln.split(b",", idx + 1)
            if len(parts) < (2 if last else idx + 1):
                return False
            v = (parts[-1] if last else parts[idx]).strip().strip(b'"').lower()
            return bool(v) and not v.startswith(self.benign) and v not in self.skip
        return is_attack


def sample_csv(path: Path, frac: float, seed: int, block: int = 64 << 20,
               parse_every: int = 1_000_000, keep: AttackFilter | None = None) -> tuple[pd.DataFrame, int]:
    """Keep each data line with probability `frac`. Returns (parsed sample, total data lines in the file).
    Adds `row_in_file` (0-based data-line number), which tests whether file order follows capture time.
    With `keep`, attack lines are kept as well; the benign lines kept are the same as without it."""
    rng = np.random.default_rng(seed)
    parts, kept, rows, n, rest = [], [], [], 0, b""
    with open_bytes(path) as f:
        header = f.readline().rstrip(b"\r\n")
        is_attack = keep.for_header(header) if keep else None
        while True:
            buf = f.read(block)
            if not buf:
                lines = [rest] if rest.strip() else []
            else:
                lines = (rest + buf).split(b"\n")
                rest = lines.pop()
            if lines:
                pick = rng.random(len(lines)) < frac
                if is_attack is not None:
                    pick |= np.fromiter((is_attack(ln) for ln in lines), bool, len(lines))
                idx = np.flatnonzero(pick)
                for i in idx:
                    ln = lines[i].rstrip(b"\r")
                    if ln:
                        kept.append(ln)
                        rows.append(n + i)
                n += len(lines)
            if len(kept) >= parse_every or (not buf and kept):
                df = _parse(header, kept)
                df["row_in_file"] = rows[: len(df)]
                parts.append(df)
                kept, rows = [], []
            if not buf:
                break
    if not parts:
        return _parse(header, []).assign(row_in_file=[]), n
    return pd.concat(parts, ignore_index=True), n


def drop_repeated_headers(df: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    """Merged CSVs repeat the header line inside the data; such rows hold column names as values."""
    if len(df.columns) < 2 or not len(df):
        return df, 0
    a, b = df.columns[0], df.columns[-1] if df.columns[-1] != "row_in_file" else df.columns[-2]
    rep = df[a].astype(str).str.strip().eq(str(a).strip()) | df[b].astype(str).str.strip().eq(str(b).strip())
    return (df[~rep].reset_index(drop=True), int(rep.sum())) if rep.any() else (df, 0)


def head_csv(path: Path, nrows: int = 5000) -> pd.DataFrame:
    with open_bytes(path) as fh:
        df = pd.read_csv(fh, nrows=nrows, low_memory=False, skipinitialspace=True, encoding=ENCODING)
    return drop_repeated_headers(df)[0]


def read_sample(spec: DatasetSpec, frac: float, seed: int = 0, log=print,
                keep_attacks: bool = False) -> tuple[pd.DataFrame, dict]:
    files, warn = spec.files()
    for w in warn:
        log(f"WARNING: {w}")
    if not files:
        raise SystemExit(f"{spec.name}: no CSV files found ({'; '.join(warn) or spec.paths})")
    frames, meta = [], {"files": {}, "warnings": warn, "sample_frac": frac, "seed": seed, "keep_attacks": keep_attacks}
    keep = AttackFilter(spec) if keep_attacks else None
    for k, f in enumerate(files):
        df, n = sample_csv(f, frac, seed + k, keep=keep)
        df, nrep = drop_repeated_headers(df)
        if nrep:
            meta.setdefault("repeated_headers", {})[f.name] = nrep
        df.columns = [normalize_name(c) for c in df.columns]
        df = df.loc[:, ~df.columns.duplicated()]
        df = df.copy()   # de-fragment (hundreds of columns) before adding one
        df["source_file"] = f.member if isinstance(f, ZipMember) else f.name   # zips: keep the date folder
        frames.append(df)
        meta["files"][str(f)] = {"rows": n, "sampled": len(df), "bytes": f.stat().st_size}  # uncompressed for zips
        if len(files) <= 200 or k % 100 == 0 or k == len(files) - 1:
            log(f"  [{k + 1}/{len(files)}] {f}: {n:,} rows, {len(df):,} sampled")
    nonempty = [f for f in frames if len(f)] or frames[:1]
    return pd.concat(nonempty, ignore_index=True), meta


# ---------------------------------------------------------------- detection
def _is_benign(vals: pd.Series, benign: list[str]) -> pd.Series:
    v = vals.astype(str).str.strip().str.lower()
    return v.str.startswith(tuple(b.lower() for b in benign)) | v.isin(BENIGN_NUMERIC)


def detect_label(df: pd.DataFrame, spec: DatasetSpec) -> tuple[str | None, str]:
    """Pick the label column: the candidate with the most classes (<= 500) that contains a benign value.
    A multi-class column beats a 0/1 column. Returns (column, how it was chosen)."""
    if spec.label_col:
        c = normalize_name(spec.label_col)
        if c not in df.columns:
            raise SystemExit(f"label_col {c!r} not in columns: {list(df.columns)[:60]}")
        return c, "config"
    best, score = None, -1
    for c in LABEL_CANDIDATES:
        if c not in df.columns:
            continue
        v = df[c].dropna()
        k = v.nunique()
        if k < 2 or k > 500 or not _is_benign(v, spec.benign).any():
            continue
        s = k + (1000 if v.dtype == object else 0)
        if s > score:
            best, score = c, s
    if best:
        return best, "detected"
    if spec.label_from_file or df["source_file"].nunique() > 1:
        return None, "file name"
    return None, "none"


DATE_FORMATS = ["%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S",
                "%Y-%m-%d %H:%M", "%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%d/%m/%Y %I:%M:%S %p",
                "%m/%d/%Y %I:%M:%S %p", "%d/%m/%Y %H:%M", "%m/%d/%Y %H:%M", "%d/%m/%Y %I:%M %p", "%m/%d/%Y %I:%M %p"]


def infer_dayfirst(s: pd.Series) -> bool | None:
    """For a/b/yyyy dates: True if some a > 12 (day first), False if some b > 12, None if undecidable."""
    m = s.astype(str).str.extract(r"^\s*(\d{1,2})[/.-](\d{1,2})[/.-]\d{2,4}").dropna().astype(int)
    if m.empty:
        return None
    if (m[0] > 12).any() and not (m[1] > 12).any():
        return True
    if (m[1] > 12).any() and not (m[0] > 12).any():
        return False
    return None


DATE_PART = r"\d{4}-\d{1,2}-\d{1,2}|\d{1,2}[/.]\d{1,2}[/.]\d{2,4}"


def parse_dates(col: pd.Series, dayfirst: bool | None = None) -> tuple[pd.Series, str]:
    """Strings -> datetimes. Values without a calendar date (e.g. "17:11.3", an Excel-mangled mm:ss.f) become
    NaT instead of being read as today's date. Picks one explicit format that parses >= 99% of a sample of the
    dated values (fast, and never mixes day/month order between rows); falls back to pandas' per-row parser."""
    raw = col.astype(str).str.strip()
    dated = raw.str.contains(DATE_PART, regex=True, na=False)
    s = raw[dated]
    out = pd.Series(pd.NaT, index=col.index, dtype="datetime64[ns]")
    if not len(s):
        return out, "date string (no value has a calendar date)"
    if dayfirst is None:
        dayfirst = infer_dayfirst(s)
    probe = s.sample(min(len(s), 2000), random_state=0)
    fmts = DATE_FORMATS
    if dayfirst is not None:     # drop the other day/month order
        other = "%m/%d" if dayfirst else "%d/%m"
        fmts = [f for f in fmts if not f.startswith(other)]
    how = None
    for f in fmts:
        if pd.to_datetime(probe, format=f, errors="coerce").notna().mean() >= 0.99:
            t, how = pd.to_datetime(s, format=f, errors="coerce"), f"date string {f}"
            break
    if how is None:
        try:
            t = pd.to_datetime(s, errors="coerce", format="mixed", dayfirst=bool(dayfirst))
        except (TypeError, ValueError):
            t = pd.to_datetime(s, errors="coerce", dayfirst=bool(dayfirst))
        how = f"date string (mixed, dayfirst={bool(dayfirst)})"
    if getattr(t.dt, "tz", None) is not None:
        t = t.dt.tz_convert(None)
    out.loc[t.index] = t.astype("datetime64[ns]")
    nodate = int((~dated & raw.ne("") & col.notna()).sum())
    return out, how + (f"; {nodate:,} values without a date" if nodate else "")


def to_seconds(col: pd.Series, unit: str | None = None, dayfirst: bool | None = None) -> tuple[pd.Series, str]:
    """Capture-time column -> float Unix seconds. Numbers: unit from config or magnitude. Strings: dates,
    with day/month order from config or inferred from the values (see infer_dayfirst)."""
    num = pd.to_numeric(col, errors="coerce")
    if num.notna().mean() > 0.5:
        if unit is None:
            m = float(num.abs().median())
            unit = "ns" if m > 1e17 else "us" if m > 1e14 else "ms" if m > 1e11 else "s"
        scale = {"s": 1.0, "ms": 1e-3, "us": 1e-6, "ns": 1e-9}[unit]
        return num.astype(float) * scale, unit
    t, how = parse_dates(col, dayfirst)
    return (t - pd.Timestamp("1970-01-01")).dt.total_seconds(), how


def plausible_capture_time(t: pd.Series) -> bool:
    """Most parsed values between 1995 and 2035 and not all equal (unparsable values are not counted, so a
    column with many mangled timestamps still counts)."""
    v = t.dropna()
    ok = v.between(7.9e8, 2.06e9)
    return len(v) > 0 and ok.mean() > 0.5 and v[ok].nunique() > 10


def detect_flag(df: pd.DataFrame, spec: DatasetSpec, label_col: str | None) -> str | None:
    """A benign/attack column next to the class column (e.g. Aposemat: binary_classification)."""
    cands = [normalize_name(spec.flag_col)] if spec.flag_col else FLAG_CANDIDATES
    for c in cands:
        if c in df.columns and c != label_col:
            v = df[c].dropna()
            if 2 <= v.nunique() <= 3 and _is_benign(v, spec.benign).any():
                return c
    return None


def detect_time(df: pd.DataFrame, spec: DatasetSpec) -> tuple[str | None, pd.Series | None, str]:
    cands = [normalize_name(spec.time_col)] if spec.time_col else TIME_CANDIDATES
    for c in cands:
        if c not in df.columns:
            if spec.time_col:
                raise SystemExit(f"time_col {c!r} not in columns: {list(df.columns)[:60]}")
            continue
        t, how = to_seconds(df[c], spec.time_unit, spec.dayfirst)
        if spec.time_col or plausible_capture_time(t):
            return c, t, how
    return None, None, "none"


def time_like_columns(columns) -> list[str]:
    return [c for c in columns if re.search(TIME_NAME, c)]
