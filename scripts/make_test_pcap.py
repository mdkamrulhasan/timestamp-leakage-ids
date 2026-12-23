"""Tiny PCAP that triggers the NTLFlowLyzer single-packet IAT bug (root-cause smoke test).

  python scripts/make_test_pcap.py out.pcap

Three TCP flows on 2017-07-07 15:00 UTC: a lone SYN (1 packet), a SYN answered by 3 backward packets (1 forward
packet), and a normal 7-packet exchange. Stock NTLFlowLyzer writes the epoch time into 12 IAT columns of flow 1 and
6 of flow 2; the patched tool writes 0. A fourth flow is UDP (one packet each way): V1.0 as released
skips it; the v1udp builds (third_party/ntlflowlyzer/v1-udp.patch) keep it, and stock then leaks its 12
forward and backward IAT columns.
"""
import dpkt, socket, sys
# Flows at 2017-07-07 15:00:00 UTC (= 11:00 Toronto EDT), like CIC-IDS2017 Friday
T0 = 1499439600.0
def pkt(src, dst, sp, dp, flags, payload=b""):
    tcp = dpkt.tcp.TCP(sport=sp, dport=dp, flags=flags, win=1024, data=payload)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=6, data=tcp)
    ip.len = len(ip)
    eth = dpkt.ethernet.Ethernet(src=b"\x00"*6, dst=b"\x11"*6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
    return bytes(eth)
def udp(src, dst, sp, dp, payload=b"x" * 20):
    u = dpkt.udp.UDP(sport=sp, dport=dp, data=payload)
    u.ulen = len(u)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=17, data=u)
    ip.len = len(ip)
    eth = dpkt.ethernet.Ethernet(src=b"\x00"*6, dst=b"\x11"*6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
    return bytes(eth)
S, A, F, R, P = dpkt.tcp.TH_SYN, dpkt.tcp.TH_ACK, dpkt.tcp.TH_FIN, dpkt.tcp.TH_RST, dpkt.tcp.TH_PUSH
C, V = "192.168.10.5", "192.168.10.50"
evs = []
# flow A: lone SYN (port scan probe): 1 fwd, 0 bwd
evs.append((T0 + 0.0, pkt(C, V, 40001, 22, S)))
# flow B: SYN, then 3 backward packets only (1 fwd, 3 bwd)
evs += [(T0 + 10.0, pkt(C, V, 40002, 80, S)),
        (T0 + 10.1, pkt(V, C, 80, 40002, S | A)),
        (T0 + 10.3, pkt(V, C, 80, 40002, S | A)),
        (T0 + 10.7, pkt(V, C, 80, 40002, R | A))]
# flow C: normal short TCP exchange (4 fwd, 3 bwd)
b = T0 + 20.0
evs += [(b+0.00, pkt(C, V, 40003, 80, S)), (b+0.01, pkt(V, C, 80, 40003, S|A)),
        (b+0.02, pkt(C, V, 40003, 80, A)), (b+0.03, pkt(C, V, 40003, 80, P|A, b"GET / HTTP/1.1\r\n\r\n")),
        (b+0.05, pkt(V, C, 80, 40003, P|A, b"HTTP/1.1 200 OK\r\n\r\n")),
        (b+0.06, pkt(C, V, 40003, 80, F|A)), (b+0.07, pkt(V, C, 80, 40003, F|A))]
# flow D (UDP, skipped by V1.0 as released): DNS-style query + answer, 1 fwd + 1 bwd packet
evs += [(T0 + 30.0, udp(C, "192.168.10.3", 53001, 53)), (T0 + 30.002, udp("192.168.10.3", C, 53, 53001))]
with open(sys.argv[1], "wb") as f:
    w = dpkt.pcap.Writer(f)
    for ts, buf in sorted(evs, key=lambda e: e[0]):
        w.writepkt(buf, ts=ts)
