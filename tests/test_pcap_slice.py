"""pcap_slice.py: pcapng -> classic pcap keeps every timestamp exact; bad downloads get distinct messages."""
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "pcap_slice.py"


def run(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)], capture_output=True, text=True)


def classic_records(path):
    b = Path(path).read_bytes()
    assert b[:4] == b"\xd4\xc3\xb2\xa1"
    out, i = [], 24
    while i < len(b):
        sec, usec, incl, orig = struct.unpack("<IIII", b[i:i + 16])
        out.append((sec, usec, orig, b[i + 16:i + 16 + incl]))
        i += 16 + incl
    return out


def blk(t, body):
    body += b"\0" * (-len(body) % 4)
    n = len(body) + 12
    return struct.pack("<II", t, n) + body + struct.pack("<I", n)


def to_pcapng(recs, exp=6, offset=0):
    """Write recs as pcapng with if_tsresol 10^-exp (and optional if_tsoffset)."""
    shb = blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    opts = b""
    if exp != 6:
        opts += struct.pack("<HH", 9, 1) + bytes([exp]) + b"\0\0\0"
    if offset:
        opts += struct.pack("<HHq", 14, 8, offset)
    idb = blk(1, struct.pack("<HHI", 1, 0, 0) + opts + (struct.pack("<HH", 0, 0) if opts else b""))
    epbs = b""
    for sec, usec, orig, data in recs:
        ticks = ((sec - offset) * 10 ** 6 + usec) * 10 ** exp // 10 ** 6
        epbs += blk(6, struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), orig) + data)
    return shb + idb + epbs


@pytest.fixture
def pcap(tmp_path):
    p = tmp_path / "t.pcap"
    subprocess.run([sys.executable, str(ROOT / "scripts" / "make_test_pcap.py"), str(p)], check=True)
    # add sub-second timestamps that a float round trip could disturb
    b = bytearray(p.read_bytes())
    i, k = 24, 0
    while i < len(b):
        sec, usec, incl, _ = struct.unpack("<IIII", b[i:i + 16])
        b[i + 4:i + 8] = struct.pack("<I", (123457 + 99991 * k) % 10 ** 6)
        i += 16 + incl
        k += 1
    p.write_bytes(bytes(b))
    return p


@pytest.mark.parametrize("exp,offset", [(6, 0), (9, 0), (6, 3600)])
def test_pcapng_roundtrip_exact(pcap, tmp_path, exp, offset):
    recs = classic_records(pcap)
    ng = tmp_path / "t.pcapng"
    ng.write_bytes(to_pcapng(recs, exp, offset))
    out = tmp_path / "back.pcap"
    r = run("convert", ng, out)
    assert r.returncode == 0, r.stderr
    assert "(exact)" in r.stdout
    assert classic_records(out) == recs


def test_head_from_pcapng(pcap, tmp_path):
    ng = tmp_path / "t.pcapng"
    ng.write_bytes(to_pcapng(classic_records(pcap)))
    out = tmp_path / "h.pcap"
    assert run("head", ng, out, "--max-bytes", 300).returncode == 0
    assert classic_records(out) == classic_records(pcap)[:len(classic_records(out))]


def test_html_page(tmp_path):
    f = tmp_path / "Friday-WorkingHours.pcap"
    f.write_text("<!DOCTYPE html><html><head><title>UNB</title></head></html>")
    r = run("info", f)
    assert r.returncode != 0 and "HTML" in r.stderr


def test_truncated(pcap, tmp_path):
    cut = tmp_path / "cut.pcap"
    cut.write_bytes(pcap.read_bytes()[:-7])
    r = run("info", cut)
    assert r.returncode == 2 and "incomplete" in r.stdout
    assert run("convert", cut, tmp_path / "x.pcap").returncode != 0
    assert not (tmp_path / "x.pcap").exists()
