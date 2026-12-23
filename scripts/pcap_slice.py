"""Check, convert and slice packet captures without tshark/editcap (pure Python).

  python scripts/pcap_slice.py sniff   <in>                              # format only, from the first bytes (instant)
  python scripts/pcap_slice.py info    <in>  [--sha256]                  # format, packets, first/last time (UTC), truncation
  python scripts/pcap_slice.py convert <in> <out.pcap>                   # pcapng -> classic pcap (copy if already classic)
  python scripts/pcap_slice.py head    <in> <out.pcap> --max-bytes 1e9   # first ~1 GB of packets
  python scripts/pcap_slice.py range   <in> <out.pcap> --start 2017-07-07T17:00 --end 2017-07-07T19:00   # UTC

Input may be classic pcap (micro- or nanosecond) or pcapng. Output is always classic pcap, which is what
NTLFlowLyzer reads (dpkt.pcap.Reader). From classic pcap, records are copied byte for byte. From pcapng, each
packet's timestamp is converted with integer arithmetic to a microsecond pcap: exact when the capture has
microsecond resolution (the pcapng default, and CIC-IDS2017's); finer resolutions are rounded to the nearest
microsecond and `info`/`convert` report the largest rounding. A nanosecond pcap is not written on purpose:
dpkt returns Decimal timestamps for those, which NTLFlowLyzer mixes with floats and fails on.

The input is sniffed first, so an HTML page saved by a redirected download, a gzip/zip archive, an empty file
or a file cut off mid-packet each get their own message.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys
from datetime import datetime, timezone

PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 6), b"\xa1\xb2\xc3\xd4": (">", 6),
              b"\x4d\x3c\xb2\xa1": ("<", 9), b"\xa1\xb2\x3c\x4d": (">", 9)}
PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"


class Truncated(Exception):
    pass


def sniff(path: str) -> tuple[str, str]:
    """(kind, human message). kind is pcap | pcapng | other."""
    size = os.path.getsize(path)
    if size == 0:
        return "other", "empty file (download failed)"
    with open(path, "rb") as f:
        head = f.read(512)
    if head[:4] in PCAP_MAGIC:
        return "pcap", f"classic pcap ({'nano' if PCAP_MAGIC[head[:4]][1] == 9 else 'micro'}second timestamps), {size / 1e9:.3f} GB"
    if head[:4] == PCAPNG_SHB:
        return "pcapng", f"pcapng, {size / 1e9:.3f} GB"
    low = head.lstrip().lower()
    if low.startswith((b"<!doctype", b"<html", b"<?xml", b"<head")) or b"<html" in low:
        return "other", (f"an HTML/web page of {size:,} bytes, not a capture: the download link redirected to a web "
                         "page (open the file in a text editor to see where). Download again from a direct file link.")
    if head[:2] == b"\x1f\x8b":
        return "other", "a gzip archive: decompress first (gunzip / tar xzf)"
    if head[:4] == b"PK\x03\x04":
        return "other", "a zip archive: unzip first"
    if head[:4] in (b"git ", b"vers") or head.startswith(b"version https://git-lfs"):
        return "other", "a Git LFS pointer file, not the capture: download with the 'resolve' URL, not 'blob'"
    return "other", f"unknown format (first bytes {head[:8].hex()}), {size:,} bytes"


def _read(f, n):
    b = f.read(n)
    if len(b) < n:
        raise Truncated(f"file ends mid-record at byte {f.tell():,}")
    return b


def classic_records(f):
    """Yield (header_dict, None) once, then (sec, frac, raw_record_bytes)."""
    gh = _read(f, 24)
    end, prec = PCAP_MAGIC[gh[:4]]
    yield {"global": gh, "prec": prec, "end": end, "linktype": struct.unpack(end + "I", gh[20:24])[0]}
    rh = struct.Struct(end + "IIII")
    while True:
        h = f.read(16)
        if not h:
            return
        if len(h) < 16:
            raise Truncated(f"file ends mid-record header at byte {f.tell():,}")
        sec, frac, incl, _ = rh.unpack(h)
        data = _read(f, incl)
        yield sec, frac, h + data


def _tsresol(opt: int) -> tuple[int, int]:
    """if_tsresol byte -> (base, exponent): units are base**-exponent seconds."""
    return (2, opt & 0x7F) if opt & 0x80 else (10, opt)


def pcapng_packets(f, stats: dict):
    """Yield (linktype, snaplen, sec, usec, caplen, origlen, data) with exact integer timestamp conversion."""
    ifaces = []
    end = "<"
    while True:
        bh = f.read(8)
        if not bh:
            return
        if len(bh) < 8:
            raise Truncated(f"file ends mid-block at byte {f.tell():,}")
        btype_raw = bh[:4]
        if btype_raw == PCAPNG_SHB:
            bom = _read(f, 4)
            end = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">" if bom == b"\x1a\x2b\x3c\x4d" else None
            if end is None:
                raise ValueError("pcapng: bad byte-order magic")
            blen = struct.unpack(end + "I", bh[4:8])[0]
            _read(f, blen - 12)
            ifaces = []                                  # a new section restarts interface numbering
            continue
        btype, blen = struct.unpack(end + "II", bh)
        if blen < 12 or blen % 4:
            raise ValueError(f"pcapng: bad block length {blen} at byte {f.tell() - 8:,}")
        body = _read(f, blen - 8)[:-4]                   # strip trailing length
        if btype == 1:                                   # Interface Description Block
            linktype, _, snaplen = struct.unpack(end + "HHI", body[:8])
            base, exp, offset = 10, 6, 0
            opts = body[8:]
            while len(opts) >= 4:
                code, olen = struct.unpack(end + "HH", opts[:4])
                val = opts[4:4 + olen]
                if code == 0:
                    break
                if code == 9 and olen >= 1:
                    base, exp = _tsresol(val[0])
                elif code == 14 and olen == 8:
                    offset = struct.unpack(end + "q", val)[0]
                opts = opts[4 + olen + (-olen % 4):]
            ifaces.append((linktype, snaplen, base, exp, offset))
            stats.setdefault("resolutions", set()).add(f"{base}^-{exp}")
        elif btype in (6, 2):                            # Enhanced Packet Block / obsolete Packet Block
            if btype == 6:
                iid, hi, lo, caplen, origlen = struct.unpack(end + "IIIII", body[:20])
            else:
                iid, _, hi, lo, caplen, origlen = struct.unpack(end + "HHIIII", body[:20])
            data = body[20:20 + caplen]
            linktype, snaplen, base, exp, offset = ifaces[iid]
            ticks = (hi << 32) | lo
            if base == 10 and exp <= 6:
                us_total = ticks * 10 ** (6 - exp)
                err = 0.0
            else:
                den = base ** exp                       # exact integer rounding to microseconds
                us_total, rem = divmod(ticks * 10 ** 6 + den // 2, den)
                err = abs((rem - den // 2) / den)
            stats["max_round_us"] = max(stats.get("max_round_us", 0.0), err)
            sec, usec = divmod(us_total, 10 ** 6)
            yield linktype, snaplen, sec + offset, usec, caplen, origlen, data
        elif btype == 3:                                 # Simple Packet Block: no timestamp
            stats["simple_packets_skipped"] = stats.get("simple_packets_skipped", 0) + 1
        # other blocks (name resolution, statistics, custom) carry no packets


def iter_packets(path: str, stats: dict):
    """Yield ('global', bytes) once, then (ts_float, record_bytes) as classic-pcap records."""
    kind, msg = sniff(path)
    stats["format"] = msg
    if kind == "other":
        raise SystemExit(f"{path}: {msg}")
    with open(path, "rb") as f:
        if kind == "pcap":
            it = classic_records(f)
            hdr = next(it)
            yield "global", hdr["global"]
            unit = 10.0 ** -hdr["prec"]
            for sec, frac, rec in it:
                yield sec + frac * unit, rec
            return
        rh = struct.Struct("<IIII")
        linktype0 = None
        for linktype, snaplen, sec, usec, caplen, origlen, data in pcapng_packets(f, stats):
            if linktype0 is None:
                linktype0 = linktype
                yield "global", struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, max(snaplen, 262144), linktype)
            elif linktype != linktype0:
                raise SystemExit(f"{path}: interfaces with different link types ({linktype0}, {linktype}); "
                                 "a classic pcap holds one. Split the capture per interface first.")
            yield sec + usec * 1e-6, rh.pack(sec, usec, caplen, origlen) + data


def utc(ts) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if ts is not None else "-"


def parse_utc(s: str) -> float:
    return datetime.fromisoformat(s).replace(tzinfo=timezone.utc).timestamp()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["sniff", "info", "convert", "head", "range"])
    ap.add_argument("src")
    ap.add_argument("dst", nargs="?")
    ap.add_argument("--max-bytes", type=float, default=1e9)
    ap.add_argument("--start", help="UTC, ISO format")
    ap.add_argument("--end", help="UTC, ISO format")
    ap.add_argument("--sha256", action="store_true", help="info: also print the file's SHA-256")
    a = ap.parse_args()
    if a.cmd == "sniff":
        kind, msg = sniff(a.src)
        print(f"{kind}: {msg}")
        sys.exit(0 if kind != "other" else 1)
    if a.cmd != "info" and not a.dst:
        sys.exit("give an output file")
    lo = parse_utc(a.start) if a.start else float("-inf")
    hi = parse_utc(a.end) if a.end else float("inf")
    stats: dict = {}
    n = size = 0
    first = last = None
    truncated = None
    out = open(a.dst + ".part", "wb") if a.dst else None
    try:
        for ts, rec in iter_packets(a.src, stats):
            if ts == "global":
                if out:
                    out.write(rec)
                continue
            if a.cmd == "range" and not (lo <= ts < hi):
                if ts >= hi and n:          # captures are time-ordered: stop once past the window
                    break
                continue
            if out:
                out.write(rec)
            n += 1
            size += len(rec)
            first = ts if first is None else first
            last = ts
            if a.cmd == "head" and size >= a.max_bytes:
                break
    except Truncated as e:
        truncated = str(e)
    finally:
        if out:
            out.close()
    print(f"input: {stats.get('format', '?')}")
    if "resolutions" in stats:
        r = ", ".join(sorted(stats["resolutions"]))
        print(f"pcapng timestamp resolution: {r} s; largest rounding to microseconds: {stats.get('max_round_us', 0.0):.3f} us"
              + ("  (exact)" if stats.get("max_round_us", 0.0) == 0 else ""))
    if stats.get("simple_packets_skipped"):
        print(f"skipped {stats['simple_packets_skipped']:,} simple packet blocks (no timestamp)")
    print(f"{n:,} packets, {size / 1e9:.3f} GB of records, {utc(first)} .. {utc(last)}")
    if truncated:
        print(f"WARNING: {truncated}: the download is incomplete (resume it, e.g. wget -c / curl -C -). "
              "Packets before the cut were read.")
    if a.sha256:
        h = hashlib.sha256()
        with open(a.src, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 24), b""):
                h.update(chunk)
        print(f"sha256: {h.hexdigest()}")
    if out:
        if truncated and a.cmd == "convert":
            os.remove(a.dst + ".part")
            sys.exit("not converted: the input is truncated")
        os.replace(a.dst + ".part", a.dst)
        print(f"wrote {a.dst} (classic pcap)")
    if truncated and a.cmd == "info":
        sys.exit(2)


if __name__ == "__main__":
    main()
