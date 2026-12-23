# NTLFlowLyzer single-packet IAT fix

`iat-single-packet.patch` applies to https://github.com/ahlashkari/NTLFlowLyzer at
`d99cd5377faaed53b39450ce262652902501188d` (master, 2026-05-28; `calculate_IAT` is unchanged since the first
commit, Nov 2023). Stock `calculate_IAT` returns `[timestamp]` for a single packet, so every IAT statistic of a
one-packet flow or direction holds the packet's epoch capture time. The patch returns `[]` instead (features fall
back to 0). Applied by `scripts/slurm/setup_ntlflowlyzer.sh`; see `REPRODUCE.md`.

The same patch applies to NLFlowLyzer-V1.0 (`c5406e1`, Nov 2023; module folder `NLFlowLyzer/`), the code behind
BCCC-CIC-IDS2017; the setup script rewrites the path. The bug was first reported publicly by Pietikainen,
arXiv 2612.12931 (Dec 2026).

These patches modify NTLFlowLyzer / NLFlowLyzer, which is licensed under GPL-3.0, and are distributed under the same licence.
