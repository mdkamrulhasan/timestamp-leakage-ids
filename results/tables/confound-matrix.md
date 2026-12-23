# Schedule confounding across datasets

Fixed features (epoch values zeroed where the release leaks). A: AUROC of benign inside vs. outside the attack windows, hour-of-day matched; placebo = same windows moved to attack-free times; specific = hour matched minus placebo. B: benign FPR inside / outside the windows at 1% validation FPR, 60-min blocked split (GBDT; Isolation Forest benign-only in brackets). C: GBDT retrained with benign only inside (IN) or only outside (OUT) the windows; TPR at 1% FPR and FPR inside the windows.

| Dataset | benign in windows | A hour-matched | A placebo | A specific | B FPR out -> in (GBDT) | B ratio GBDT [IF] | C TPR IN / OUT | C in-window FPR IN / OUT |
|---|---|---|---|---|---|---|---|---|
| Cloud-DDoS-2024 (BCCC, NTLFlowLyzer) | 16.8% | 0.92 | 0.72 | 0.20 | 0.26% -> 1.65% | 6.8 [2.3] | 0.18 / 0.20 | 0.001 / 0.031 |
| CIC-IDS2017 (BCCC, NTLFlowLyzer) | 32.2% | 0.59 | 0.58 | 0.02 | 0.21% -> 0.27% | 1.7 [1.0] | 0.68 / 0.65 | 0.003 / 0.007 |
| cPacket-IDS-2026 (BCCC) | 45.9% | 0.86 | 0.60 | 0.26 | 1.28% -> 0.60% | 0.4 [1.5] | 0.97 / 0.97 | 0.007 / 0.007 |
| Aposemat IoT-Bot-2024 (BCCC) | 84.2% | 0.96 | 0.83 | 0.13 | 3.62% -> 30.56% | 22.8 [0.4] | 0.79 / 0.30 | 0.270 / 0.267 |
| CSE-CIC-IDS2018 (original, CICFlowMeter) | 24.7% | 0.68 | 0.58 | 0.11 | 0.74% -> 3.23% | 4.7 [0.8] | 0.65 / 0.67 | 0.132 / 0.135 |
| NF-UNSW-NB15-v3 (NetFlow v3) | 57.9% | 0.75 | 0.72 | 0.03 | 0.77% -> 1.24% | 1.6 [1.4] | 1.00 / 1.00 | 0.012 / 0.019 |
