# Diagnostics for the two unexplained results

Values are detection rates (%) at 1% benign FPR, mean ± SD over seeds, unless stated. Views and columns are explained in scripts/diag_sentinel.py and REPRODUCE.md.

## Check against the published runs

102 repeated runs; largest difference 0.05 points (lr ddos fixed default seed 2). OK.

## Logistic regression, held-out family

| view | ddos | portscan |
|---|---|---|
| leaky | 78.9 ± 1.4 | 4.8 ± 1.5 |
| fixed | 11.8 ± 1.2 | 51.1 ± 0.1 |
| const | 75.6 ± 3.1 | 4.4 ± 1.3 |
| shuffled | 78.0 ± 7.4 | 6.0 ± 0.2 |
| flags | 14.2 ± 1.4 | 4.0 ± 1.2 |
| only-all | 15.5 ± 0.8 | 5.1 ± 2.2 |
| only-fwd | 13.4 ± 1.9 | 51.3 ± 0.2 |
| only-bwd | 70.9 ± 3.5 | 51.0 ± 0.1 |
| no-iat | 47.1 ± 6.2 | 1.8 ± 0.3 |

### ddos: where the logit comes from

Mean contribution of each feature group, relative to the mean benign validation flow. The threshold is set by the row 'benign, top 1%'. A class is detected when its total reaches the threshold.

**leaky** (threshold +20.34)

| flows | sentinel % | not_iat | other_iat | sentinel_cols_all | sentinel_cols_bwd | sentinel_cols_fwd | total | flagged % |
|---|---|---|---|---|---|---|---|---|
| benign, top 1% | 76 | +22.19 | +0.61 | -2.06 | +0.08 | +0.35 | +21.18 |  |
| ddos_loit (held out) | 0 | +18.30 | +0.85 | +1.55 | +0.72 | +0.39 | +21.81 | 78.9 ± 1.4 |
| benign | 35 | +0.00 | +0.00 | +0.00 | +0.01 | +0.00 | +0.02 | 1.0 ± 0.0 |
| botnet_ares | 83 | +22.05 | +0.55 | +0.05 | -2.56 | +0.23 | +20.33 | 73.5 ± 0.0 |
| dos_goldeneye | 6 | +20.76 | -1.81 | +1.78 | +1.56 | +1.21 | +23.51 | 66.7 ± 1.1 |
| dos_hulk | 38 | +24.19 | +0.49 | -1.12 | +0.28 | -0.37 | +23.48 | 60.3 ± 0.0 |
| dos_slowhttptest | 28 | +18.76 | +0.29 | +0.64 | +0.58 | +1.34 | +21.61 | 65.1 ± 0.0 |
| dos_slowloris | 19 | +21.13 | -1.79 | +0.84 | +0.61 | +0.99 | +21.78 | 71.1 ± 0.0 |
| ftp-patator | 59 | +21.58 | -0.14 | -0.46 | -0.79 | +0.38 | +20.57 | 58.1 ± 4.7 |
| port_scan | 100 | +26.03 | +0.53 | +0.64 | -3.84 | +0.39 | +23.75 | 99.0 ± 0.0 |
| ssh-patator | 48 | +20.01 | -0.08 | -0.89 | -0.62 | +0.18 | +18.61 | 6.4 ± 1.6 |
| web_brute_force | 48 | +16.76 | +1.03 | -1.24 | +0.34 | +0.47 | +17.36 | 0.0 ± 0.0 |
| web_xss | 45 | +16.64 | +1.16 | -1.16 | +0.35 | +0.45 | +17.43 | 0.8 ± 0.0 |

Same model given repaired features: ddos_loit 0.7 ± 0.0 flagged.

**fixed** (threshold +19.26)

| flows | sentinel % | not_iat | other_iat | sentinel_cols_all | sentinel_cols_bwd | sentinel_cols_fwd | total | flagged % |
|---|---|---|---|---|---|---|---|---|
| benign, top 1% | 93 | +22.68 | -2.15 | +5.49 | -3.90 | -2.67 | +19.46 |  |
| ddos_loit (held out) | 0 | +14.00 | +4.55 | -5.70 | -2.47 | +6.29 | +16.67 | 11.8 ± 1.2 |
| benign | 35 | -0.02 | +0.08 | -0.08 | +0.03 | +0.01 | +0.03 | 1.0 ± 0.0 |
| botnet_ares | 83 | +22.97 | -2.30 | +5.80 | -4.12 | -2.94 | +19.40 | 72.4 ± 1.5 |
| dos_goldeneye | 6 | +14.58 | +4.22 | -14.60 | +7.39 | +11.19 | +22.78 | 72.7 ± 0.2 |
| dos_hulk | 38 | +25.57 | -2.38 | +5.56 | -3.85 | -2.59 | +22.30 | 64.3 ± 0.2 |
| dos_slowhttptest | 28 | +16.81 | +10.74 | -17.10 | +0.73 | +9.75 | +20.92 | 67.7 ± 0.0 |
| dos_slowloris | 19 | +18.86 | +2.36 | -12.39 | +4.62 | +7.58 | +21.04 | 73.4 ± 0.5 |
| ftp-patator | 59 | +18.61 | -2.20 | +0.51 | +1.45 | +1.17 | +19.53 | 67.4 ± 0.1 |
| port_scan | 100 | +26.57 | -2.62 | +6.30 | -4.16 | -3.11 | +22.97 | 99.0 ± 0.0 |
| ssh-patator | 48 | +14.08 | -2.35 | -1.43 | +4.97 | +2.36 | +17.64 | 22.8 ± 1.0 |
| web_brute_force | 48 | +12.78 | +2.95 | -1.83 | +0.23 | +2.33 | +16.46 | 0.0 ± 0.0 |
| web_xss | 45 | +12.78 | +3.51 | -1.89 | -0.15 | +2.32 | +16.57 | 0.4 ± 0.0 |

**const** (threshold +21.13)

| flows | sentinel % | not_iat | other_iat | sentinel_cols_all | sentinel_cols_bwd | sentinel_cols_fwd | total | flagged % |
|---|---|---|---|---|---|---|---|---|
| benign, top 1% | 92 | +23.58 | +0.51 | -3.61 | +0.44 | +0.48 | +21.40 |  |
| ddos_loit (held out) | 0 | +18.98 | +0.96 | +1.51 | +0.74 | +0.32 | +22.52 | 75.6 ± 3.1 |
| benign | 35 | +0.00 | +0.00 | +0.00 | +0.01 | +0.00 | +0.02 | 1.0 ± 0.0 |
| botnet_ares | 83 | +22.86 | +0.51 | +0.07 | -2.61 | +0.31 | +21.14 | 73.5 ± 0.1 |
| dos_goldeneye | 6 | +21.77 | -1.58 | +1.72 | +1.57 | +1.14 | +24.61 | 68.7 ± 0.4 |
| dos_hulk | 38 | +25.14 | +0.44 | -1.09 | +0.30 | -0.35 | +24.44 | 64.4 ± 0.1 |
| dos_slowhttptest | 28 | +19.43 | +0.51 | +0.59 | +0.59 | +1.31 | +22.42 | 67.4 ± 0.0 |
| dos_slowloris | 19 | +21.85 | -1.64 | +0.80 | +0.63 | +0.95 | +22.59 | 73.2 ± 0.2 |
| ftp-patator | 59 | +22.39 | -0.13 | -0.45 | -0.82 | +0.39 | +21.38 | 62.7 ± 2.1 |
| port_scan | 100 | +26.85 | +0.48 | +0.65 | -3.92 | +0.49 | +24.55 | 99.0 ± 0.0 |
| ssh-patator | 48 | +20.88 | -0.07 | -0.87 | -0.66 | +0.14 | +19.42 | 7.1 ± 1.0 |
| web_brute_force | 48 | +17.47 | +1.07 | -1.24 | +0.36 | +0.48 | +18.14 | 0.0 ± 0.0 |
| web_xss | 45 | +17.34 | +1.20 | -1.15 | +0.37 | +0.46 | +18.22 | 0.8 ± 0.0 |

Same model given repaired features: ddos_loit 0.7 ± 0.0 flagged.

**shuffled** (threshold +20.85)

| flows | sentinel % | not_iat | other_iat | sentinel_cols_all | sentinel_cols_bwd | sentinel_cols_fwd | total | flagged % |
|---|---|---|---|---|---|---|---|---|
| benign, top 1% | 70 | +22.38 | +0.63 | -1.46 | -0.00 | +0.38 | +21.93 |  |
| ddos_loit (held out) | 0 | +18.96 | +0.84 | +1.49 | +0.77 | +0.31 | +22.36 | 78.0 ± 7.4 |
| benign | 35 | +0.00 | +0.00 | +0.00 | +0.01 | +0.00 | +0.02 | 1.0 ± 0.0 |
| botnet_ares | 83 | +22.58 | +0.58 | +0.07 | -2.66 | +0.31 | +20.87 | 73.5 ± 0.1 |
| dos_goldeneye | 6 | +21.78 | -1.87 | +1.70 | +1.58 | +1.12 | +24.30 | 68.5 ± 1.2 |
| dos_hulk | 38 | +24.72 | +0.51 | -1.08 | +0.32 | -0.34 | +24.12 | 64.3 ± 0.0 |
| dos_slowhttptest | 28 | +19.47 | +0.22 | +0.59 | +0.61 | +1.28 | +22.18 | 67.8 ± 0.2 |
| dos_slowloris | 19 | +21.83 | -1.84 | +0.80 | +0.64 | +0.93 | +22.36 | 73.6 ± 0.7 |
| ftp-patator | 59 | +22.14 | -0.13 | -0.45 | -0.85 | +0.38 | +21.10 | 60.9 ± 4.8 |
| port_scan | 100 | +26.61 | +0.55 | +0.64 | -4.00 | +0.49 | +24.29 | 99.0 ± 0.0 |
| ssh-patator | 48 | +20.63 | -0.07 | -0.86 | -0.70 | +0.13 | +19.13 | 6.7 ± 0.9 |
| web_brute_force | 48 | +17.22 | +1.02 | -1.22 | +0.37 | +0.48 | +17.88 | 0.0 ± 0.0 |
| web_xss | 45 | +17.10 | +1.15 | -1.14 | +0.39 | +0.46 | +17.95 | 0.8 ± 0.0 |

Same model given repaired features: ddos_loit 0.7 ± 0.0 flagged.

**flags** (threshold +18.01)

| flows | sentinel % | flag_all | flag_bwd | flag_fwd | not_iat | other_iat | sentinel_cols_all | sentinel_cols_bwd | sentinel_cols_fwd | total | flagged % |
|---|---|---|---|---|---|---|---|---|---|---|---|
| benign, top 1% | 93 | -5.18 | +0.50 | -0.57 | +26.49 | -2.80 | +6.26 | -3.78 | -2.70 | +18.21 |  |
| ddos_loit (held out) | 0 | +1.79 | +0.66 | +0.23 | +10.20 | +5.57 | -7.07 | -2.43 | +6.63 | +15.60 | 14.2 ± 1.4 |
| benign | 35 | -0.00 | +0.01 | -0.00 | -0.03 | +0.09 | -0.09 | +0.03 | +0.01 | +0.03 | 1.0 ± 0.0 |
| botnet_ares | 83 | +0.75 | -1.67 | -0.49 | +23.07 | -3.05 | +6.66 | -4.00 | -3.00 | +18.27 | 73.6 ± 0.0 |
| dos_goldeneye | 6 | +1.33 | +0.57 | +0.20 | +11.46 | +6.53 | -17.37 | +7.26 | +11.59 | +21.57 | 71.6 ± 0.8 |
| dos_hulk | 38 | -1.15 | +0.43 | -0.05 | +24.94 | -3.12 | +6.45 | -3.74 | -2.63 | +21.13 | 64.7 ± 0.1 |
| dos_slowhttptest | 28 | -0.23 | +0.39 | +0.05 | +15.74 | +13.44 | -20.60 | +0.80 | +9.91 | +19.51 | 67.9 ± 0.0 |
| dos_slowloris | 19 | +0.29 | +0.54 | +0.10 | +17.58 | +3.99 | -14.86 | +4.54 | +7.76 | +19.94 | 73.8 ± 0.4 |
| ftp-patator | 59 | -0.89 | -0.77 | -0.12 | +19.11 | -2.45 | +0.75 | +1.33 | +1.25 | +18.21 | 66.4 ± 1.1 |
| port_scan | 100 | +1.69 | -2.62 | -0.63 | +26.56 | -3.44 | +7.32 | -4.04 | -3.17 | +21.67 | 99.1 ± 0.0 |
| ssh-patator | 48 | -2.02 | -0.92 | +0.22 | +15.77 | -2.66 | -1.16 | +4.70 | +2.49 | +16.42 | 26.1 ± 1.1 |
| web_brute_force | 48 | -2.01 | +0.52 | -0.15 | +13.16 | +3.35 | -2.33 | +0.24 | +2.39 | +15.18 | 0.0 ± 0.0 |
| web_xss | 45 | -1.84 | +0.60 | -0.15 | +12.90 | +3.97 | -2.46 | -0.13 | +2.37 | +15.27 | 0.4 ± 0.0 |

**only-all** (threshold +19.13)

| flows | sentinel % | not_iat | other_iat | sentinel_cols_all | sentinel_cols_bwd | sentinel_cols_fwd | total | flagged % |
|---|---|---|---|---|---|---|---|---|
| benign, top 1% | 78 | +27.99 | -0.95 | -3.36 | -2.94 | -1.01 | +19.72 |  |
| ddos_loit (held out) | 0 | +7.19 | +5.05 | +1.84 | -2.23 | +5.12 | +16.96 | 15.5 ± 0.8 |
| benign | 35 | -0.06 | +0.06 | -0.00 | +0.03 | +0.00 | +0.03 | 1.0 ± 0.0 |
| botnet_ares | 83 | +26.09 | -2.17 | +1.00 | -3.80 | -1.83 | +19.30 | 72.5 ± 1.5 |
| dos_goldeneye | 6 | +1.99 | +5.23 | +1.05 | +7.01 | +6.98 | +22.25 | 70.2 ± 0.4 |
| dos_hulk | 38 | +30.49 | -2.23 | -1.11 | -3.54 | -1.48 | +22.12 | 60.4 ± 0.0 |
| dos_slowhttptest | 28 | +5.31 | +11.01 | -0.87 | +0.72 | +4.41 | +20.58 | 63.3 ± 0.3 |
| dos_slowloris | 19 | +9.96 | +2.95 | -0.12 | +4.01 | +4.28 | +21.07 | 71.7 ± 0.3 |
| ftp-patator | 59 | +19.23 | -1.68 | -0.96 | +1.39 | +1.33 | +19.31 | 62.3 ± 0.5 |
| port_scan | 100 | +28.86 | -2.49 | +2.07 | -3.83 | -1.90 | +22.70 | 99.1 ± 0.0 |
| ssh-patator | 48 | +14.07 | -1.82 | -2.26 | +4.63 | +2.92 | +17.54 | 26.6 ± 2.3 |
| web_brute_force | 48 | +14.82 | +3.15 | -2.29 | +0.00 | +0.60 | +16.28 | 0.0 ± 0.0 |
| web_xss | 45 | +14.73 | +3.67 | -2.10 | -0.38 | +0.40 | +16.33 | 0.4 ± 0.0 |

Same model given repaired features: ddos_loit 0.2 ± 0.0 flagged.

**only-fwd** (threshold +20.34)

| flows | sentinel % | not_iat | other_iat | sentinel_cols_all | sentinel_cols_bwd | sentinel_cols_fwd | total | flagged % |
|---|---|---|---|---|---|---|---|---|
| benign, top 1% | 70 | +22.53 | -0.24 | +1.86 | -3.33 | +0.28 | +21.10 |  |
| ddos_loit (held out) | 0 | +17.38 | +6.73 | -3.68 | -2.48 | +0.01 | +17.96 | 13.4 ± 1.9 |
| benign | 35 | -0.01 | +0.06 | -0.06 | +0.03 | +0.00 | +0.03 | 1.0 ± 0.0 |
| botnet_ares | 83 | +22.66 | -2.26 | +4.13 | -4.36 | +0.34 | +20.52 | 73.2 ± 0.4 |
| dos_goldeneye | 6 | +19.11 | +6.62 | -10.42 | +8.25 | +0.22 | +23.78 | 72.7 ± 0.3 |
| dos_hulk | 38 | +25.62 | -2.33 | +4.13 | -4.06 | -0.06 | +23.30 | 60.4 ± 0.0 |
| dos_slowhttptest | 28 | +21.07 | +13.37 | -13.71 | +0.92 | +0.31 | +21.96 | 65.7 ± 0.1 |
| dos_slowloris | 19 | +23.49 | +3.50 | -9.91 | +4.53 | +0.20 | +21.82 | 71.1 ± 0.1 |
| ftp-patator | 59 | +19.76 | -1.50 | +0.54 | +1.59 | +0.16 | +20.55 | 65.0 ± 0.1 |
| port_scan | 100 | +25.95 | -2.64 | +4.65 | -4.40 | +0.46 | +24.01 | 99.0 ± 0.0 |
| ssh-patator | 48 | +16.15 | -1.66 | -0.87 | +5.21 | -0.11 | +18.71 | 22.2 ± 1.0 |
| web_brute_force | 48 | +14.35 | +4.25 | -1.26 | -0.07 | +0.21 | +17.47 | 0.0 ± 0.0 |
| web_xss | 45 | +14.33 | +4.86 | -1.31 | -0.51 | +0.21 | +17.57 | 0.1 ± 0.2 |

Same model given repaired features: ddos_loit 17.3 ± 2.5 flagged.

**only-bwd** (threshold +18.86)

| flows | sentinel % | not_iat | other_iat | sentinel_cols_all | sentinel_cols_bwd | sentinel_cols_fwd | total | flagged % |
|---|---|---|---|---|---|---|---|---|
| benign, top 1% | 93 | +19.31 | -1.63 | +4.61 | +0.65 | -3.85 | +19.09 |  |
| ddos_loit (held out) | 0 | +16.95 | +1.75 | -5.46 | +0.96 | +5.71 | +19.91 | 70.9 ± 3.5 |
| benign | 35 | -0.00 | +0.06 | -0.07 | +0.01 | +0.04 | +0.03 | 1.0 ± 0.0 |
| botnet_ares | 83 | +22.74 | -1.75 | +4.81 | -2.62 | -4.16 | +19.03 | 72.5 ± 1.5 |
| dos_goldeneye | 6 | +19.38 | +2.29 | -13.39 | +1.20 | +12.93 | +22.41 | 68.6 ± 1.1 |
| dos_hulk | 38 | +22.48 | -1.79 | +4.82 | +0.53 | -3.95 | +22.10 | 64.3 ± 0.2 |
| dos_slowhttptest | 28 | +17.97 | +5.87 | -17.23 | +0.58 | +13.31 | +20.49 | 67.4 ± 0.1 |
| dos_slowloris | 19 | +20.07 | +1.62 | -12.18 | +0.60 | +10.02 | +20.13 | 73.8 ± 0.4 |
| ftp-patator | 59 | +19.69 | -1.77 | +1.11 | -0.99 | +1.08 | +19.12 | 67.6 ± 0.1 |
| port_scan | 100 | +27.54 | -1.92 | +5.46 | -4.04 | -4.53 | +22.52 | 99.0 ± 0.0 |
| ssh-patator | 48 | +16.72 | -1.88 | +0.37 | -1.04 | +2.96 | +17.12 | 10.9 ± 2.2 |
| web_brute_force | 48 | +13.98 | +1.04 | -2.08 | +0.52 | +2.58 | +16.04 | 0.0 ± 0.0 |
| web_xss | 45 | +13.96 | +1.35 | -2.31 | +0.58 | +2.55 | +16.13 | 1.1 ± 0.0 |

Same model given repaired features: ddos_loit 5.8 ± 1.4 flagged.

**no-iat** (threshold +23.55)

| flows | sentinel % | not_iat | total | flagged % |
|---|---|---|---|---|
| benign, top 1% | 92 | +23.81 | +23.81 |  |
| ddos_loit (held out) | 0 | +23.72 | +23.72 | 47.1 ± 6.2 |
| benign | 35 | +0.02 | +0.02 | 1.0 ± 0.0 |
| botnet_ares | 83 | +23.59 | +23.59 | 73.7 ± 0.0 |
| dos_goldeneye | 6 | +25.88 | +25.88 | 68.6 ± 1.1 |
| dos_hulk | 38 | +26.43 | +26.43 | 63.7 ± 0.1 |
| dos_slowhttptest | 28 | +24.63 | +24.63 | 67.1 ± 0.1 |
| dos_slowloris | 19 | +25.08 | +25.08 | 72.6 ± 0.1 |
| ftp-patator | 59 | +23.76 | +23.76 | 67.5 ± 0.1 |
| port_scan | 100 | +26.85 | +26.85 | 99.0 ± 0.0 |
| ssh-patator | 48 | +21.62 | +21.62 | 1.2 ± 0.0 |
| web_brute_force | 48 | +20.37 | +20.37 | 0.0 ± 0.0 |
| web_xss | 45 | +20.51 | +20.51 | 1.0 ± 0.2 |

### portscan: where the logit comes from

Mean contribution of each feature group, relative to the mean benign validation flow. The threshold is set by the row 'benign, top 1%'. A class is detected when its total reaches the threshold.

**leaky** (threshold +21.14)

| flows | sentinel % | not_iat | other_iat | sentinel_cols_all | sentinel_cols_bwd | sentinel_cols_fwd | total | flagged % |
|---|---|---|---|---|---|---|---|---|
| benign, top 1% | 79 | +23.42 | +0.69 | -3.08 | -0.04 | +0.74 | +21.72 |  |
| port_scan (held out) | 100 | +20.57 | +0.77 | +0.98 | -2.40 | +0.97 | +20.88 | 4.8 ± 1.5 |
| benign | 35 | +0.01 | +0.00 | +0.00 | +0.01 | +0.00 | +0.03 | 1.0 ± 0.0 |
| botnet_ares | 83 | +19.17 | +0.76 | +0.27 | -1.69 | +0.69 | +19.20 | 3.3 ± 0.0 |
| ddos_loit | 0 | +23.50 | +0.20 | +1.72 | +0.28 | +0.16 | +25.86 | 99.5 ± 0.0 |
| dos_goldeneye | 6 | +22.55 | -3.11 | +1.69 | +1.59 | +0.93 | +23.65 | 74.1 ± 0.3 |
| dos_hulk | 38 | +24.90 | +0.68 | -1.12 | -0.11 | -0.31 | +24.05 | 60.6 ± 0.0 |
| dos_slowhttptest | 27 | +21.22 | -1.01 | +0.33 | +0.45 | +1.25 | +22.23 | 62.8 ± 0.1 |
| dos_slowloris | 20 | +23.58 | -2.81 | +0.59 | +0.44 | +0.88 | +22.69 | 70.4 ± 0.4 |
| ftp-patator | 59 | +21.71 | -0.28 | -0.58 | -0.29 | +0.47 | +21.05 | 50.7 ± 0.0 |
| ssh-patator | 48 | +21.01 | -0.19 | -1.23 | +0.03 | -0.05 | +19.58 | 22.1 ± 7.4 |
| web_brute_force | 51 | +18.52 | +0.83 | -1.70 | -0.07 | +0.57 | +18.15 | 0.0 ± 0.0 |
| web_xss | 49 | +18.45 | +0.87 | -1.63 | -0.09 | +0.58 | +18.19 | 0.0 ± 0.0 |

Same model given repaired features: port_scan 0.6 ± 0.0 flagged.

**fixed** (threshold +20.29)

| flows | sentinel % | not_iat | other_iat | sentinel_cols_all | sentinel_cols_bwd | sentinel_cols_fwd | total | flagged % |
|---|---|---|---|---|---|---|---|---|
| benign, top 1% | 93 | +21.51 | -0.86 | +3.00 | -2.16 | -1.00 | +20.48 |  |
| port_scan (held out) | 100 | +21.54 | -1.17 | +3.47 | -2.31 | -1.16 | +20.38 | 51.1 ± 0.1 |
| benign | 35 | +0.01 | +0.05 | -0.05 | +0.02 | +0.01 | +0.03 | 1.0 ± 0.0 |
| botnet_ares | 83 | +19.68 | -0.95 | +3.04 | -2.28 | -1.08 | +18.41 | 46.9 ± 0.3 |
| ddos_loit | 0 | +23.36 | +3.53 | -1.74 | -1.10 | +0.70 | +24.75 | 99.5 ± 0.0 |
| dos_goldeneye | 6 | +21.56 | +1.04 | -7.19 | +4.96 | +2.80 | +23.17 | 77.2 ± 0.4 |
| dos_hulk | 38 | +24.28 | -1.04 | +3.15 | -2.11 | -1.04 | +23.24 | 65.6 ± 0.2 |
| dos_slowhttptest | 27 | +22.56 | +6.81 | -11.95 | +0.89 | +3.39 | +21.71 | 66.7 ± 0.5 |
| dos_slowloris | 20 | +25.29 | -0.07 | -8.13 | +2.42 | +2.54 | +22.04 | 72.1 ± 0.4 |
| ftp-patator | 59 | +19.40 | -1.37 | +1.09 | +0.77 | +0.39 | +20.29 | 67.3 ± 0.5 |
| ssh-patator | 48 | +16.21 | -1.40 | +0.50 | +2.36 | +1.11 | +18.78 | 30.8 ± 1.0 |
| web_brute_force | 51 | +15.56 | +2.58 | -0.80 | -0.46 | +0.51 | +17.40 | 0.0 ± 0.0 |
| web_xss | 49 | +15.73 | +2.86 | -0.90 | -0.65 | +0.47 | +17.51 | 0.0 ± 0.0 |

**const** (threshold +20.87)

| flows | sentinel % | not_iat | other_iat | sentinel_cols_all | sentinel_cols_bwd | sentinel_cols_fwd | total | flagged % |
|---|---|---|---|---|---|---|---|---|
| benign, top 1% | 92 | +23.86 | +0.69 | -4.22 | +0.00 | +0.77 | +21.10 |  |
| port_scan (held out) | 100 | +20.68 | +0.72 | +0.91 | -2.50 | +0.83 | +20.63 | 4.4 ± 1.3 |
| benign | 35 | +0.01 | +0.01 | +0.00 | +0.01 | +0.00 | +0.03 | 1.0 ± 0.0 |
| botnet_ares | 83 | +19.19 | +0.72 | +0.22 | -1.77 | +0.58 | +18.94 | 3.3 ± 0.0 |
| ddos_loit | 0 | +23.08 | +0.26 | +1.75 | +0.29 | +0.26 | +25.63 | 99.5 ± 0.0 |
| dos_goldeneye | 6 | +21.86 | -3.00 | +1.78 | +1.65 | +1.06 | +23.36 | 73.5 ± 1.3 |
| dos_hulk | 38 | +24.73 | +0.64 | -1.13 | -0.11 | -0.34 | +23.78 | 65.2 ± 0.4 |
| dos_slowhttptest | 27 | +20.58 | -0.85 | +0.43 | +0.47 | +1.34 | +21.97 | 65.3 ± 0.2 |
| dos_slowloris | 20 | +23.18 | -2.72 | +0.67 | +0.46 | +0.97 | +22.56 | 72.4 ± 0.3 |
| ftp-patator | 59 | +21.48 | -0.30 | -0.56 | -0.30 | +0.47 | +20.78 | 52.9 ± 0.1 |
| ssh-patator | 48 | +20.62 | -0.22 | -1.17 | +0.04 | +0.03 | +19.29 | 18.9 ± 2.6 |
| web_brute_force | 51 | +18.21 | +0.85 | -1.66 | -0.07 | +0.56 | +17.89 | 0.0 ± 0.0 |
| web_xss | 49 | +18.15 | +0.90 | -1.58 | -0.09 | +0.56 | +17.94 | 0.0 ± 0.0 |

Same model given repaired features: port_scan 0.6 ± 0.0 flagged.

**shuffled** (threshold +20.35)

| flows | sentinel % | not_iat | other_iat | sentinel_cols_all | sentinel_cols_bwd | sentinel_cols_fwd | total | flagged % |
|---|---|---|---|---|---|---|---|---|
| benign, top 1% | 70 | +22.18 | +0.64 | -2.17 | -0.03 | +0.55 | +21.18 |  |
| port_scan (held out) | 100 | +20.17 | +0.76 | +0.91 | -2.51 | +0.83 | +20.16 | 6.0 ± 0.2 |
| benign | 35 | +0.01 | +0.00 | +0.00 | +0.01 | +0.00 | +0.02 | 1.0 ± 0.0 |
| botnet_ares | 83 | +18.62 | +0.75 | +0.23 | -1.76 | +0.58 | +18.43 | 3.3 ± 0.0 |
| ddos_loit | 0 | +22.61 | +0.20 | +1.71 | +0.30 | +0.22 | +25.04 | 99.5 ± 0.0 |
| dos_goldeneye | 6 | +21.51 | -3.06 | +1.72 | +1.61 | +0.98 | +22.76 | 73.1 ± 0.7 |
| dos_hulk | 38 | +24.05 | +0.68 | -1.11 | -0.09 | -0.32 | +23.21 | 65.1 ± 0.1 |
| dos_slowhttptest | 27 | +20.31 | -1.00 | +0.39 | +0.47 | +1.26 | +21.43 | 65.8 ± 0.3 |
| dos_slowloris | 20 | +22.71 | -2.76 | +0.63 | +0.45 | +0.90 | +21.93 | 71.9 ± 0.7 |
| ftp-patator | 59 | +20.92 | -0.27 | -0.55 | -0.31 | +0.45 | +20.23 | 53.0 ± 0.3 |
| ssh-patator | 48 | +20.12 | -0.18 | -1.17 | +0.00 | -0.00 | +18.77 | 17.0 ± 3.6 |
| web_brute_force | 51 | +17.69 | +0.82 | -1.64 | -0.05 | +0.54 | +17.36 | 0.0 ± 0.0 |
| web_xss | 49 | +17.64 | +0.86 | -1.56 | -0.07 | +0.55 | +17.41 | 0.0 ± 0.0 |

Same model given repaired features: port_scan 0.6 ± 0.0 flagged.

**flags** (threshold +19.10)

| flows | sentinel % | flag_all | flag_bwd | flag_fwd | not_iat | other_iat | sentinel_cols_all | sentinel_cols_bwd | sentinel_cols_fwd | total | flagged % |
|---|---|---|---|---|---|---|---|---|---|---|---|
| benign, top 1% | 93 | -6.48 | +0.28 | +0.28 | +25.99 | -1.71 | +4.36 | -1.97 | -1.46 | +19.29 |  |
| port_scan (held out) | 100 | +2.01 | -1.25 | +0.31 | +18.72 | -2.23 | +5.26 | -2.11 | -1.73 | +18.98 | 4.0 ± 1.2 |
| benign | 35 | -0.00 | +0.00 | +0.00 | +0.01 | +0.07 | -0.07 | +0.02 | +0.01 | +0.03 | 1.0 ± 0.0 |
| botnet_ares | 83 | +0.89 | -0.80 | +0.25 | +17.98 | -1.94 | +4.59 | -2.09 | -1.62 | +17.27 | 36.2 ± 6.9 |
| ddos_loit | 0 | +2.13 | +0.32 | -0.11 | +20.30 | +4.42 | -3.99 | -1.06 | +1.71 | +23.71 | 99.5 ± 0.0 |
| dos_goldeneye | 6 | +1.59 | +0.27 | -0.10 | +19.06 | +3.59 | -11.78 | +4.60 | +4.75 | +21.98 | 77.7 ± 0.5 |
| dos_hulk | 38 | -1.34 | +0.20 | +0.02 | +23.98 | -2.00 | +4.71 | -1.94 | -1.53 | +22.11 | 66.2 ± 0.2 |
| dos_slowhttptest | 27 | -0.26 | +0.19 | -0.03 | +22.27 | +9.87 | -18.03 | +0.98 | +5.41 | +20.40 | 63.2 ± 0.8 |
| dos_slowloris | 20 | +0.24 | +0.24 | -0.05 | +24.43 | +1.98 | -12.38 | +2.50 | +4.01 | +20.97 | 72.7 ± 0.1 |
| ftp-patator | 59 | -1.06 | -0.37 | +0.06 | +19.64 | -1.78 | +1.51 | +0.53 | +0.50 | +19.04 | 36.4 ± 4.9 |
| ssh-patator | 48 | -2.40 | -0.44 | -0.11 | +18.41 | -1.90 | +0.89 | +1.84 | +1.31 | +17.60 | 30.9 ± 1.1 |
| web_brute_force | 51 | -2.70 | +0.23 | +0.08 | +16.63 | +2.73 | -1.47 | -0.24 | +0.96 | +16.22 | 0.0 ± 0.0 |
| web_xss | 49 | -2.54 | +0.27 | +0.09 | +16.53 | +3.07 | -1.68 | -0.39 | +0.94 | +16.29 | 0.0 ± 0.0 |

**only-all** (threshold +19.73)

| flows | sentinel % | not_iat | other_iat | sentinel_cols_all | sentinel_cols_bwd | sentinel_cols_fwd | total | flagged % |
|---|---|---|---|---|---|---|---|---|
| benign, top 1% | 73 | +26.62 | -0.13 | -3.82 | -1.39 | -0.92 | +20.37 |  |
| port_scan (held out) | 100 | +22.31 | -1.25 | +2.04 | -1.85 | -1.71 | +19.53 | 5.1 ± 2.2 |
| benign | 35 | -0.03 | +0.04 | -0.00 | +0.01 | -0.00 | +0.03 | 1.0 ± 0.0 |
| botnet_ares | 83 | +21.42 | -1.07 | +0.94 | -1.83 | -1.66 | +17.79 | 3.2 ± 0.1 |
| ddos_loit | 0 | +16.91 | +2.67 | +2.03 | -1.08 | +3.72 | +24.25 | 99.5 ± 0.0 |
| dos_goldeneye | 6 | +10.91 | +1.42 | +1.34 | +3.39 | +5.35 | +22.41 | 77.4 ± 0.2 |
| dos_hulk | 38 | +28.15 | -1.13 | -1.20 | -1.71 | -1.36 | +22.74 | 60.7 ± 0.0 |
| dos_slowhttptest | 27 | +12.15 | +5.84 | -0.70 | +0.46 | +3.48 | +21.22 | 62.0 ± 0.3 |
| dos_slowloris | 20 | +16.49 | +0.56 | -0.06 | +2.24 | +3.67 | +22.89 | 70.2 ± 0.0 |
| ftp-patator | 59 | +19.88 | -1.25 | -0.98 | +0.61 | +1.40 | +19.67 | 53.7 ± 1.3 |
| ssh-patator | 48 | +16.41 | -1.31 | -2.28 | +2.11 | +3.34 | +18.27 | 35.9 ± 2.7 |
| web_brute_force | 51 | +17.65 | +1.81 | -2.62 | -0.06 | +0.05 | +16.83 | 0.0 ± 0.0 |
| web_xss | 49 | +17.73 | +2.02 | -2.48 | -0.23 | -0.16 | +16.89 | 0.0 ± 0.0 |

Same model given repaired features: port_scan 0.6 ± 0.0 flagged.

**only-fwd** (threshold +21.55)

| flows | sentinel % | not_iat | other_iat | sentinel_cols_all | sentinel_cols_bwd | sentinel_cols_fwd | total | flagged % |
|---|---|---|---|---|---|---|---|---|
| benign, top 1% | 74 | +21.73 | +0.06 | +1.64 | -1.95 | +0.80 | +22.28 |  |
| port_scan (held out) | 100 | +20.64 | -1.29 | +3.56 | -2.60 | +1.31 | +21.61 | 51.3 ± 0.2 |
| benign | 35 | +0.02 | +0.05 | -0.05 | +0.02 | +0.00 | +0.03 | 1.0 ± 0.0 |
| botnet_ares | 83 | +19.21 | -1.04 | +3.07 | -2.57 | +1.03 | +19.70 | 46.9 ± 0.3 |
| ddos_loit | 0 | +26.49 | +4.39 | -3.21 | -1.19 | -0.49 | +25.99 | 99.6 ± 0.0 |
| dos_goldeneye | 6 | +25.13 | +1.96 | -8.28 | +5.79 | -0.30 | +24.30 | 77.2 ± 0.3 |
| dos_hulk | 38 | +24.76 | -1.13 | +3.15 | -2.37 | +0.04 | +24.44 | 60.6 ± 0.0 |
| dos_slowhttptest | 27 | +25.90 | +8.10 | -12.20 | +1.09 | +0.08 | +22.97 | 61.1 ± 0.5 |
| dos_slowloris | 20 | +28.46 | +0.41 | -8.43 | +2.61 | -0.06 | +22.99 | 69.4 ± 0.1 |
| ftp-patator | 59 | +20.61 | -1.23 | +0.96 | +0.87 | +0.28 | +21.49 | 61.3 ± 1.9 |
| ssh-patator | 48 | +18.54 | -1.28 | +0.63 | +2.59 | -0.45 | +20.03 | 30.9 ± 2.7 |
| web_brute_force | 51 | +16.89 | +3.07 | -1.08 | -0.63 | +0.39 | +18.64 | 0.0 ± 0.0 |
| web_xss | 49 | +17.03 | +3.39 | -1.25 | -0.85 | +0.41 | +18.73 | 0.0 ± 0.0 |

Same model given repaired features: port_scan 1.4 ± 0.2 flagged.

**only-bwd** (threshold +19.65)

| flows | sentinel % | not_iat | other_iat | sentinel_cols_all | sentinel_cols_bwd | sentinel_cols_fwd | total | flagged % |
|---|---|---|---|---|---|---|---|---|
| benign, top 1% | 93 | +19.49 | -1.10 | +3.05 | +0.25 | -1.84 | +19.84 |  |
| port_scan (held out) | 100 | +22.24 | -1.35 | +3.57 | -2.61 | -2.14 | +19.71 | 51.0 ± 0.1 |
| benign | 35 | +0.01 | +0.05 | -0.05 | +0.01 | +0.02 | +0.03 | 1.0 ± 0.0 |
| botnet_ares | 83 | +19.63 | -1.19 | +3.07 | -1.76 | -1.95 | +17.79 | 46.8 ± 0.3 |
| ddos_loit | 0 | +22.84 | +2.02 | -2.20 | +0.52 | +1.24 | +24.43 | 99.5 ± 0.0 |
| dos_goldeneye | 6 | +22.72 | +1.34 | -7.85 | +1.30 | +5.04 | +22.55 | 73.5 ± 1.1 |
| dos_hulk | 38 | +22.52 | -1.24 | +3.24 | +0.12 | -1.94 | +22.71 | 65.7 ± 0.2 |
| dos_slowhttptest | 27 | +22.17 | +5.19 | -13.26 | +0.45 | +6.55 | +21.11 | 67.6 ± 0.2 |
| dos_slowloris | 20 | +24.15 | +0.74 | -8.87 | +0.40 | +4.68 | +21.11 | 72.4 ± 0.4 |
| ftp-patator | 59 | +19.65 | -1.35 | +1.43 | -0.47 | +0.37 | +19.64 | 67.6 ± 0.3 |
| ssh-patator | 48 | +17.27 | -1.41 | +1.31 | -0.36 | +1.30 | +18.11 | 28.9 ± 2.4 |
| web_brute_force | 51 | +15.36 | +1.31 | -1.09 | +0.10 | +1.03 | +16.71 | 0.0 ± 0.0 |
| web_xss | 49 | +15.44 | +1.49 | -1.29 | +0.13 | +1.02 | +16.79 | 0.0 ± 0.0 |

Same model given repaired features: port_scan 56.4 ± 3.8 flagged.

**no-iat** (threshold +21.72)

| flows | sentinel % | not_iat | total | flagged % |
|---|---|---|---|---|
| benign, top 1% | 92 | +21.94 | +21.94 |  |
| port_scan (held out) | 100 | +21.22 | +21.22 | 1.8 ± 0.3 |
| benign | 35 | +0.02 | +0.02 | 1.0 ± 0.0 |
| botnet_ares | 83 | +19.70 | +19.70 | 3.3 ± 0.0 |
| ddos_loit | 0 | +25.96 | +25.96 | 99.4 ± 0.0 |
| dos_goldeneye | 6 | +23.25 | +23.25 | 74.1 ± 0.3 |
| dos_hulk | 38 | +24.27 | +24.27 | 65.1 ± 0.1 |
| dos_slowhttptest | 27 | +22.85 | +22.85 | 67.2 ± 0.1 |
| dos_slowloris | 20 | +24.80 | +24.80 | 71.2 ± 0.1 |
| ftp-patator | 59 | +21.56 | +21.56 | 43.9 ± 10.4 |
| ssh-patator | 48 | +19.87 | +19.87 | 2.1 ± 2.0 |
| web_brute_force | 51 | +18.52 | +18.52 | 0.0 ± 0.0 |
| web_xss | 49 | +18.63 | +18.63 | 0.0 ± 0.0 |

## k-NN on Cloud-DDoS-2024

| view | input | ack_rst | bypass | misc | syn | random |
|---|---|---|---|---|---|---|
| leaky | raw | 81.6 ± 0.2 | 98.9 ± 0.0 | 77.2 ± 0.0 | 79.5 ± 0.2 | 94.8 ± 0.0 |
| fixed | raw | 77.5 ± 0.5 | 4.0 ± 0.0 | 74.3 ± 0.8 | 74.4 ± 0.8 | 90.1 ± 0.3 |
| const | raw | 77.7 ± 0.5 | 4.0 ± 0.0 | 74.4 ± 0.9 | 74.4 ± 0.8 | 90.1 ± 0.3 |
| shuffled | raw | 76.0 ± 0.3 | 27.8 ± 11.1 | 73.0 ± 0.3 | 73.5 ± 0.4 | 89.5 ± 0.2 |
| flags | raw | 77.5 ± 0.5 | 4.0 ± 0.0 | 74.3 ± 0.8 | 74.4 ± 0.8 | 90.1 ± 0.3 |
| leaky | slog | 84.0 ± 2.4 | 99.1 ± 0.1 | 78.5 ± 0.2 | 81.5 ± 0.4 | 93.6 ± 0.2 |
| fixed | slog | 76.2 ± 0.4 | 4.0 ± 0.0 | 73.4 ± 0.8 | 73.3 ± 0.5 | 89.7 ± 0.2 |
| const | slog | 76.3 ± 0.4 | 4.0 ± 0.0 | 73.3 ± 0.8 | 73.3 ± 0.5 | 89.7 ± 0.1 |
| shuffled | slog | 74.9 ± 0.5 | 31.0 ± 8.9 | 72.2 ± 0.4 | 72.4 ± 0.2 | 89.1 ± 0.0 |
| flags | slog | 76.2 ± 0.4 | 4.0 ± 0.0 | 73.4 ± 0.8 | 73.3 ± 0.5 | 89.8 ± 0.1 |
| leaky | quantile | 80.9 ± 0.9 | 4.1 ± 0.0 | 75.1 ± 0.1 | 76.4 ± 0.1 | 94.9 ± 0.2 |
| fixed | quantile | 76.4 ± 0.6 | 4.0 ± 0.0 | 72.6 ± 0.7 | 72.4 ± 0.3 | 89.7 ± 0.1 |
| const | quantile | 76.4 ± 0.6 | 4.0 ± 0.0 | 72.6 ± 0.6 | 72.6 ± 0.4 | 89.7 ± 0.1 |
| shuffled | quantile | 69.2 ± 0.1 | 4.7 ± 0.5 | 66.4 ± 0.3 | 69.0 ± 1.2 | 83.6 ± 5.1 |
| flags | quantile | 76.4 ± 0.6 | 4.0 ± 0.0 | 72.6 ± 0.7 | 72.4 ± 0.3 | 89.7 ± 0.1 |

### Neighbours of the test flows

Held-out attack flows (for `random`: all attacks) and benign flows, labels weighted by their number of test flows. 'Sentinel share of distance' is the part of the squared distance due to the sentinel columns.

| fold | input | view | flows | sentinel % | attack neighbours % | same pattern % | sentinel share of distance % | median h to neighbours |
|---|---|---|---|---|---|---|---|---|
| ack_rst | raw | leaky | held-out | 21 | 88 | 100 | 16 | 1.1 |
| ack_rst | raw | leaky | benign | 70 | 4 | 100 | 43 | 0.9 |
| ack_rst | raw | fixed | held-out | 21 | 83 | 100 | 2 | 3.0 |
| ack_rst | raw | fixed | benign | 70 | 9 | 100 | 1 | 7.9 |
| ack_rst | raw | const | held-out | 21 | 83 | 100 | 0 | 2.9 |
| ack_rst | raw | const | benign | 70 | 9 | 100 | 0 | 7.9 |
| ack_rst | raw | shuffled | held-out | 21 | 83 | 100 | 11 | 2.8 |
| ack_rst | raw | shuffled | benign | 70 | 7 | 100 | 38 | 8.4 |
| ack_rst | raw | flags | held-out | 21 | 83 | 100 | 2 | 3.0 |
| ack_rst | raw | flags | benign | 70 | 9 | 100 | 1 | 7.9 |
| ack_rst | slog | leaky | held-out | 21 | 89 | 100 | 4 | 1.2 |
| ack_rst | slog | leaky | benign | 70 | 4 | 100 | 11 | 1.0 |
| ack_rst | slog | fixed | held-out | 21 | 82 | 100 | 16 | 3.3 |
| ack_rst | slog | fixed | benign | 70 | 9 | 100 | 3 | 7.8 |
| ack_rst | slog | const | held-out | 21 | 82 | 100 | 0 | 3.3 |
| ack_rst | slog | const | benign | 70 | 9 | 100 | 0 | 7.9 |
| ack_rst | slog | shuffled | held-out | 21 | 82 | 100 | 3 | 3.3 |
| ack_rst | slog | shuffled | benign | 70 | 8 | 100 | 13 | 8.0 |
| ack_rst | slog | flags | held-out | 21 | 82 | 100 | 16 | 3.3 |
| ack_rst | slog | flags | benign | 70 | 9 | 100 | 3 | 7.8 |
| ack_rst | quantile | leaky | held-out | 21 | 87 | 100 | 39 | 0.9 |
| ack_rst | quantile | leaky | benign | 70 | 3 | 100 | 74 | 0.5 |
| ack_rst | quantile | fixed | held-out | 21 | 82 | 100 | 33 | 3.3 |
| ack_rst | quantile | fixed | benign | 70 | 9 | 100 | 42 | 7.9 |
| ack_rst | quantile | const | held-out | 21 | 82 | 100 | 30 | 3.2 |
| ack_rst | quantile | const | benign | 70 | 9 | 100 | 60 | 7.9 |
| ack_rst | quantile | shuffled | held-out | 21 | 82 | 100 | 36 | 3.2 |
| ack_rst | quantile | shuffled | benign | 70 | 8 | 100 | 71 | 8.5 |
| ack_rst | quantile | flags | held-out | 21 | 82 | 100 | 33 | 3.3 |
| ack_rst | quantile | flags | benign | 70 | 9 | 100 | 42 | 7.9 |
| bypass | raw | leaky | held-out | 96 | 34 | 100 | 1 | 37.0 |
| bypass | raw | leaky | benign | 70 | 5 | 100 | 42 | 0.8 |
| bypass | raw | fixed | held-out | 96 | 34 | 100 | 0 | 38.3 |
| bypass | raw | fixed | benign | 70 | 9 | 100 | 1 | 8.1 |
| bypass | raw | const | held-out | 96 | 34 | 100 | 0 | 38.7 |
| bypass | raw | const | benign | 70 | 9 | 100 | 0 | 8.1 |
| bypass | raw | shuffled | held-out | 96 | 34 | 100 | 1 | 38.6 |
| bypass | raw | shuffled | benign | 70 | 9 | 100 | 47 | 8.2 |
| bypass | raw | flags | held-out | 96 | 34 | 100 | 0 | 38.3 |
| bypass | raw | flags | benign | 70 | 9 | 100 | 1 | 8.1 |
| bypass | slog | leaky | held-out | 96 | 34 | 100 | 0 | 37.1 |
| bypass | slog | leaky | benign | 70 | 5 | 100 | 12 | 1.0 |
| bypass | slog | fixed | held-out | 96 | 34 | 100 | 1 | 39.9 |
| bypass | slog | fixed | benign | 70 | 9 | 100 | 4 | 8.1 |
| bypass | slog | const | held-out | 96 | 34 | 100 | 0 | 38.6 |
| bypass | slog | const | benign | 70 | 9 | 100 | 0 | 8.1 |
| bypass | slog | shuffled | held-out | 96 | 34 | 100 | 0 | 38.6 |
| bypass | slog | shuffled | benign | 70 | 9 | 100 | 13 | 8.1 |
| bypass | slog | flags | held-out | 96 | 34 | 100 | 1 | 40.0 |
| bypass | slog | flags | benign | 70 | 9 | 100 | 4 | 8.1 |
| bypass | quantile | leaky | held-out | 96 | 49 | 100 | 75 | 27.8 |
| bypass | quantile | leaky | benign | 70 | 3 | 100 | 74 | 0.5 |
| bypass | quantile | fixed | held-out | 96 | 34 | 100 | 2 | 38.7 |
| bypass | quantile | fixed | benign | 70 | 9 | 100 | 42 | 8.6 |
| bypass | quantile | const | held-out | 96 | 34 | 100 | 2 | 38.7 |
| bypass | quantile | const | benign | 70 | 9 | 100 | 59 | 8.2 |
| bypass | quantile | shuffled | held-out | 96 | 31 | 100 | 58 | 43.9 |
| bypass | quantile | shuffled | benign | 70 | 10 | 100 | 76 | 8.8 |
| bypass | quantile | flags | held-out | 96 | 34 | 100 | 2 | 38.7 |
| bypass | quantile | flags | benign | 70 | 9 | 100 | 42 | 8.6 |
| misc | raw | leaky | held-out | 26 | 80 | 100 | 19 | 1.7 |
| misc | raw | leaky | benign | 70 | 4 | 100 | 43 | 0.9 |
| misc | raw | fixed | held-out | 26 | 80 | 100 | 1 | 3.0 |
| misc | raw | fixed | benign | 70 | 7 | 100 | 1 | 8.0 |
| misc | raw | const | held-out | 26 | 80 | 100 | 0 | 3.0 |
| misc | raw | const | benign | 70 | 7 | 100 | 0 | 8.0 |
| misc | raw | shuffled | held-out | 26 | 80 | 100 | 14 | 3.0 |
| misc | raw | shuffled | benign | 70 | 7 | 100 | 37 | 7.9 |
| misc | raw | flags | held-out | 26 | 80 | 100 | 1 | 3.0 |
| misc | raw | flags | benign | 70 | 7 | 100 | 1 | 8.0 |
| misc | slog | leaky | held-out | 26 | 83 | 100 | 7 | 1.7 |
| misc | slog | leaky | benign | 70 | 4 | 100 | 11 | 1.0 |
| misc | slog | fixed | held-out | 26 | 79 | 100 | 20 | 3.0 |
| misc | slog | fixed | benign | 70 | 8 | 100 | 3 | 8.0 |
| misc | slog | const | held-out | 26 | 79 | 100 | 0 | 3.0 |
| misc | slog | const | benign | 70 | 8 | 100 | 0 | 8.0 |
| misc | slog | shuffled | held-out | 26 | 79 | 100 | 4 | 3.1 |
| misc | slog | shuffled | benign | 70 | 8 | 100 | 13 | 8.4 |
| misc | slog | flags | held-out | 26 | 79 | 100 | 20 | 3.0 |
| misc | slog | flags | benign | 70 | 8 | 100 | 3 | 8.0 |
| misc | quantile | leaky | held-out | 26 | 79 | 100 | 42 | 1.5 |
| misc | quantile | leaky | benign | 70 | 3 | 100 | 75 | 0.5 |
| misc | quantile | fixed | held-out | 26 | 79 | 100 | 35 | 3.0 |
| misc | quantile | fixed | benign | 70 | 8 | 100 | 43 | 8.1 |
| misc | quantile | const | held-out | 26 | 79 | 100 | 30 | 3.0 |
| misc | quantile | const | benign | 70 | 8 | 100 | 61 | 8.1 |
| misc | quantile | shuffled | held-out | 26 | 78 | 100 | 38 | 3.0 |
| misc | quantile | shuffled | benign | 70 | 8 | 100 | 72 | 8.6 |
| misc | quantile | flags | held-out | 26 | 79 | 100 | 35 | 3.0 |
| misc | quantile | flags | benign | 70 | 8 | 100 | 43 | 8.1 |
| syn | raw | leaky | held-out | 25 | 83 | 100 | 18 | 1.4 |
| syn | raw | leaky | benign | 70 | 3 | 100 | 43 | 0.8 |
| syn | raw | fixed | held-out | 25 | 79 | 100 | 2 | 3.6 |
| syn | raw | fixed | benign | 70 | 6 | 100 | 1 | 8.2 |
| syn | raw | const | held-out | 25 | 80 | 100 | 0 | 3.6 |
| syn | raw | const | benign | 70 | 6 | 100 | 0 | 8.2 |
| syn | raw | shuffled | held-out | 25 | 80 | 100 | 13 | 3.6 |
| syn | raw | shuffled | benign | 70 | 6 | 100 | 37 | 7.8 |
| syn | raw | flags | held-out | 25 | 79 | 100 | 2 | 3.6 |
| syn | raw | flags | benign | 70 | 6 | 100 | 1 | 8.2 |
| syn | slog | leaky | held-out | 25 | 85 | 100 | 6 | 1.6 |
| syn | slog | leaky | benign | 70 | 3 | 100 | 11 | 1.0 |
| syn | slog | fixed | held-out | 25 | 78 | 100 | 18 | 3.7 |
| syn | slog | fixed | benign | 70 | 6 | 100 | 3 | 8.2 |
| syn | slog | const | held-out | 25 | 78 | 100 | 0 | 3.8 |
| syn | slog | const | benign | 70 | 6 | 100 | 0 | 8.2 |
| syn | slog | shuffled | held-out | 25 | 79 | 100 | 4 | 3.8 |
| syn | slog | shuffled | benign | 70 | 6 | 100 | 12 | 7.7 |
| syn | slog | flags | held-out | 25 | 78 | 100 | 18 | 3.7 |
| syn | slog | flags | benign | 70 | 6 | 100 | 3 | 8.2 |
| syn | quantile | leaky | held-out | 25 | 81 | 100 | 43 | 1.0 |
| syn | quantile | leaky | benign | 70 | 2 | 100 | 75 | 0.5 |
| syn | quantile | fixed | held-out | 25 | 78 | 100 | 36 | 5.5 |
| syn | quantile | fixed | benign | 70 | 6 | 100 | 42 | 8.3 |
| syn | quantile | const | held-out | 25 | 78 | 100 | 32 | 5.5 |
| syn | quantile | const | benign | 70 | 6 | 100 | 60 | 8.3 |
| syn | quantile | shuffled | held-out | 25 | 77 | 100 | 39 | 5.5 |
| syn | quantile | shuffled | benign | 70 | 6 | 100 | 71 | 8.0 |
| syn | quantile | flags | held-out | 25 | 77 | 100 | 36 | 5.5 |
| syn | quantile | flags | benign | 70 | 6 | 100 | 42 | 8.3 |
| random | raw | leaky | held-out | 67 | 96 | 100 | 15 | 0.3 |
| random | raw | leaky | benign | 70 | 5 | 100 | 43 | 0.9 |
| random | raw | fixed | held-out | 67 | 93 | 100 | 1 | 0.9 |
| random | raw | fixed | benign | 70 | 8 | 100 | 1 | 7.8 |
| random | raw | const | held-out | 67 | 93 | 100 | 0 | 0.9 |
| random | raw | const | benign | 70 | 8 | 100 | 0 | 7.8 |
| random | raw | shuffled | held-out | 67 | 93 | 100 | 57 | 0.9 |
| random | raw | shuffled | benign | 70 | 9 | 100 | 37 | 7.9 |
| random | raw | flags | held-out | 67 | 93 | 100 | 1 | 0.9 |
| random | raw | flags | benign | 70 | 8 | 100 | 2 | 7.8 |
| random | slog | leaky | held-out | 67 | 96 | 100 | 4 | 0.4 |
| random | slog | leaky | benign | 70 | 5 | 100 | 11 | 1.1 |
| random | slog | fixed | held-out | 67 | 93 | 100 | 20 | 0.9 |
| random | slog | fixed | benign | 70 | 8 | 100 | 4 | 7.9 |
| random | slog | const | held-out | 67 | 93 | 100 | 0 | 0.9 |
| random | slog | const | benign | 70 | 8 | 100 | 0 | 7.9 |
| random | slog | shuffled | held-out | 67 | 93 | 100 | 4 | 0.9 |
| random | slog | shuffled | benign | 70 | 9 | 100 | 12 | 8.0 |
| random | slog | flags | held-out | 67 | 93 | 100 | 20 | 0.9 |
| random | slog | flags | benign | 70 | 8 | 100 | 4 | 7.9 |
| random | quantile | leaky | held-out | 67 | 97 | 100 | 42 | 0.3 |
| random | quantile | leaky | benign | 70 | 4 | 100 | 74 | 0.5 |
| random | quantile | fixed | held-out | 67 | 93 | 100 | 37 | 0.9 |
| random | quantile | fixed | benign | 70 | 8 | 100 | 42 | 7.9 |
| random | quantile | const | held-out | 67 | 93 | 100 | 34 | 0.9 |
| random | quantile | const | benign | 70 | 8 | 100 | 60 | 7.9 |
| random | quantile | shuffled | held-out | 67 | 93 | 100 | 70 | 0.9 |
| random | quantile | shuffled | benign | 70 | 9 | 100 | 71 | 8.6 |
| random | quantile | flags | held-out | 67 | 93 | 100 | 37 | 0.9 |
| random | quantile | flags | benign | 70 | 8 | 100 | 42 | 7.9 |
