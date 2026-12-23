# root cause: epoch values in NTLFlowLyzer IAT features vs. single-packet directions

| run | flows | flows with epoch IAT | on diagonal | flows with a 1-packet direction | flow-level agreement | clock offset (h) |
|---|---:|---:|---:|---:|---:|---|
| v1-stock | 450,811 | 57.69% | 57.69% | 57.69% | 100.00% | 4.0 |
| v1-patched | 450,811 | 0.00% | 0.00% | 57.69% | 42.31% | - |

Per column group (epoch value in any IAT column of the group vs. that direction's packet count == 1):

| run | group | 1 pkt & epoch | 1 pkt, no epoch | >1 pkt & epoch | >1 pkt, no epoch | agreement | statistics carrying it |
|---|---|---:|---:|---:|---:|---:|---|
| v1-stock | total | 80,528 | 0 | 0 | 370,283 | 100.00% | max, mean, median, min, mode, total |
| v1-stock | fwd | 224,730 | 0 | 0 | 226,081 | 100.00% | max, mean, median, min, mode, total |
| v1-stock | bwd | 208,079 | 0 | 0 | 242,732 | 100.00% | max, mean, median, min, mode, total |
| v1-patched | total | 0 | 80,528 | 0 | 370,283 | 82.14% | - |
| v1-patched | fwd | 0 | 224,730 | 0 | 226,081 | 50.15% | - |
| v1-patched | bwd | 0 | 208,079 | 0 | 242,732 | 53.84% | - |
