# root cause: epoch values in NTLFlowLyzer IAT features vs. single-packet directions

| run | flows | flows with epoch IAT | on diagonal | flows with a 1-packet direction | flow-level agreement | clock offset (h) |
|---|---:|---:|---:|---:|---:|---|
| v1udp-stock | 626,692 | 47.07% | 47.07% | 47.07% | 100.00% | 4.0 |
| v1udp-patched | 626,692 | 0.00% | 0.00% | 47.07% | 52.93% | - |

Per column group (epoch value in any IAT column of the group vs. that direction's packet count == 1):

| run | group | 1 pkt & epoch | 1 pkt, no epoch | >1 pkt & epoch | >1 pkt, no epoch | agreement | statistics carrying it |
|---|---|---:|---:|---:|---:|---:|---|
| v1udp-stock | total | 80,816 | 0 | 0 | 545,876 | 100.00% | max, mean, median, min, mode, total |
| v1udp-stock | fwd | 259,664 | 0 | 0 | 367,028 | 100.00% | max, mean, median, min, mode, total |
| v1udp-stock | bwd | 242,720 | 0 | 0 | 383,972 | 100.00% | max, mean, median, min, mode, total |
| v1udp-patched | total | 0 | 80,816 | 0 | 545,876 | 87.10% | - |
| v1udp-patched | fwd | 0 | 259,664 | 0 | 367,028 | 58.57% | - |
| v1udp-patched | bwd | 0 | 242,720 | 0 | 383,972 | 61.27% | - |
