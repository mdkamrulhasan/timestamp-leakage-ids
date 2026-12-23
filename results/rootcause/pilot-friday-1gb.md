# root cause: epoch values in NTLFlowLyzer IAT features vs. single-packet directions

| run | flows | flows with epoch IAT | on diagonal | flows with a 1-packet direction | flow-level agreement | clock offset (h) |
|---|---:|---:|---:|---:|---:|---|
| v1-stock | 5,308 | 44.61% | 44.61% | 44.61% | 100.00% | 4.0 |
| v1-patched | 5,308 | 0.00% | 0.00% | 44.61% | 55.39% | - |

Per column group (epoch value in any IAT column of the group vs. that direction's packet count == 1):

| run | group | 1 pkt & epoch | 1 pkt, no epoch | >1 pkt & epoch | >1 pkt, no epoch | agreement | statistics carrying it |
|---|---|---:|---:|---:|---:|---:|---|
| v1-stock | total | 2,191 | 0 | 0 | 3,117 | 100.00% | max, mean, median, min, mode, total |
| v1-stock | fwd | 1,402 | 0 | 0 | 3,906 | 100.00% | max, mean, median, min, mode, total |
| v1-stock | bwd | 1,071 | 0 | 0 | 4,237 | 100.00% | max, mean, median, min, mode, total |
| v1-patched | total | 0 | 2,191 | 0 | 3,117 | 58.72% | - |
| v1-patched | fwd | 0 | 1,402 | 0 | 3,906 | 73.59% | - |
| v1-patched | bwd | 0 | 1,071 | 0 | 4,237 | 79.82% | - |
