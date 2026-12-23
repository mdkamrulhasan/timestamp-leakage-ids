# root cause: epoch values in NTLFlowLyzer IAT features vs. single-packet directions

| run | flows | flows with epoch IAT | on diagonal | flows with a 1-packet direction | flow-level agreement | clock offset (h) |
|---|---:|---:|---:|---:|---:|---|
| v1udp-stock | 11,191 | 34.09% | 34.09% | 34.09% | 100.00% | 4.0 |
| v1udp-patched | 11,191 | 0.00% | 0.00% | 34.09% | 65.91% | - |

Per column group (epoch value in any IAT column of the group vs. that direction's packet count == 1):

| run | group | 1 pkt & epoch | 1 pkt, no epoch | >1 pkt & epoch | >1 pkt, no epoch | agreement | statistics carrying it |
|---|---|---:|---:|---:|---:|---:|---|
| v1udp-stock | total | 2,191 | 0 | 0 | 9,000 | 100.00% | max, mean, median, min, mode, total |
| v1udp-stock | fwd | 2,849 | 0 | 0 | 8,342 | 100.00% | max, mean, median, min, mode, total |
| v1udp-stock | bwd | 2,518 | 0 | 0 | 8,673 | 100.00% | max, mean, median, min, mode, total |
| v1udp-patched | total | 0 | 2,191 | 0 | 9,000 | 80.42% | - |
| v1udp-patched | fwd | 0 | 2,849 | 0 | 8,342 | 74.54% | - |
| v1udp-patched | bwd | 0 | 2,518 | 0 | 8,673 | 77.50% | - |
