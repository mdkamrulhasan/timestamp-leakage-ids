# Schedule confounding: CSE-CIC-IDS2018 (original, CICFlowMeter)

809,910 flows (137,086 attack), 69 features; view: as released (no T2 suspect columns).
20 attack windows (5-min bins with >= 2 attack flows, gaps up to one bin merged); **24.7% of benign flows fall inside them**. Seeds [0, 1, 2]; at most 200,000 flows per classifier. Timing {'prep': 0.5, 'A': 29.0, 'B': 33.3, 'C': 118.6} s.

## A. Benign inside vs. outside the attack windows (fixed features)

Gradient boosting, random half split; AUROC 0.5 = no difference. Placebo = the same windows moved to random attack-free times, hour matched: what ordinary drift gives.

| comparison | AUROC mean | min | max | runs | n inside | n control | note |
|---|---|---|---|---|---|---|---|
| (a) all other benign | 0.666 | 0.663 | 0.667 | 3 | 100000 | 100000 |  |
| (b) hour-of-day matched | 0.682 | 0.680 | 0.683 | 3 | 100000 | 100000 |  |
| (c) adjacent (+/- 60 min), hour matched | 0.681 | 0.679 | 0.682 | 3 | 100000 | 100000 |  |
| placebo windows, hour matched | 0.575 | 0.528 | 0.696 | 9 | 100000 | 100000 |  |

Specific to the attack windows ((b) minus placebo): **0.106**

Top single features (AUROC, hour matched): `fwd_pkt_len_std` 0.641, `fwd_pkt_len_mean` 0.635, `fwd_seg_size_avg` 0.635, `fwd_pkt_len_max` 0.635, `fwd_seg_size_min` 0.61

## B. Benign false-positive rate inside vs. outside the windows

Threshold at 1% FPR on benign validation flows. `iforest_benign_only` never sees an attack label: if it shows the same ratio, the in-window benign traffic is unusual in itself.

### Split: random

Mean over 3 seed(s); ratio CI = 95% bootstrap over benign test flows (mean of seeds).

| model               |   fpr_out |   fpr_in |   fpr_out_same_hours |   ratio |   ratio_lo |   ratio_hi |     tpr |   n_test_benign_in |   n_test_benign_out |
|:--------------------|----------:|---------:|---------------------:|--------:|-----------:|-----------:|--------:|-------------------:|--------------------:|
| gbdt                |   0.00517 |  0.02294 |              0.00508 | 4.4874  |    3.72759 |    5.35124 | 0.95701 |            12310.3 |             37689.7 |
| iforest_benign_only |   0.01015 |  0.00704 |              0.01011 | 0.69822 |    0.54396 |    0.8628  | 0.00277 |            12310.3 |             37689.7 |

Per window (gradient boosting, test flows pooled over seeds, Wilson 95% CI):

|   window | start            | end              | label                  |   n_benign_test |     fpr |   ci_lo |   ci_hi |
|---------:|:-----------------|:-----------------|:-----------------------|----------------:|--------:|--------:|--------:|
|        0 | 2018-02-14 02:00 | 2018-02-14 03:35 | ssh-bruteforce         |             824 | 0.00243 | 0.00067 | 0.00881 |
|        1 | 2018-02-14 10:30 | 2018-02-14 12:15 | ftp-bruteforce         |            2211 | 0       | 0       | 0.00173 |
|        2 | 2018-02-15 09:25 | 2018-02-15 10:00 | dos attacks-goldeneye  |             908 | 0.00441 | 0.00171 | 0.01127 |
|        3 | 2018-02-15 11:00 | 2018-02-15 11:45 | dos attacks-slowloris  |            1149 | 0.00696 | 0.00353 | 0.01368 |
|        4 | 2018-02-16 01:45 | 2018-02-16 01:50 | dos attacks-hulk       |            4959 | 0.00464 | 0.00309 | 0.00695 |
|        6 | 2018-02-20 01:10 | 2018-02-20 01:30 | ddos attacks-loic-http |            2897 | 0.00242 | 0.00117 | 0.00498 |
|        7 | 2018-02-20 10:10 | 2018-02-20 11:20 | ddos attacks-loic-http |           11420 | 0.00298 | 0.00213 | 0.00416 |
|        8 | 2018-02-21 02:10 | 2018-02-21 02:35 | ddos attack-hoic       |            4000 | 0       | 0       | 0.00096 |
|        9 | 2018-02-21 10:05 | 2018-02-21 10:45 | ddos attack-loic-udp   |               9 | 0       | 0       | 0.29915 |
|       10 | 2018-02-22 10:55 | 2018-02-22 11:10 | brute force -web       |             501 | 0       | 0       | 0.00761 |
|       11 | 2018-02-23 02:05 | 2018-02-23 02:10 | brute force -xss       |              98 | 0       | 0       | 0.03772 |
|       12 | 2018-02-23 03:15 | 2018-02-23 03:20 | sql injection          |              72 | 0       | 0       | 0.05065 |
|       13 | 2018-02-23 10:10 | 2018-02-23 10:30 | brute force -web       |             479 | 0.00209 | 0.00037 | 0.01173 |
|       14 | 2018-02-28 01:40 | 2018-02-28 02:40 | infilteration          |             710 | 0.37324 | 0.33843 | 0.40941 |
|       15 | 2018-02-28 10:50 | 2018-02-28 12:05 | infilteration          |             898 | 0.36526 | 0.3344  | 0.39726 |
|       16 | 2018-03-01 02:00 | 2018-03-01 03:40 | infilteration          |             283 | 0.26148 | 0.21372 | 0.31563 |
|       17 | 2018-03-01 09:55 | 2018-03-01 10:55 | infilteration          |             174 | 0.45977 | 0.38739 | 0.53389 |
|       18 | 2018-03-02 01:00 | 2018-03-02 03:55 | bot                    |            2525 | 0.00515 | 0.00301 | 0.00879 |
|       19 | 2018-03-02 10:10 | 2018-03-02 13:00 | bot                    |            2814 | 0.00284 | 0.00144 | 0.0056  |

### Split: blocked60min

Mean over 3 seed(s); ratio CI = 95% bootstrap over benign test flows (mean of seeds).

| model               |   fpr_out |   fpr_in |   fpr_out_same_hours |   ratio |   ratio_lo |   ratio_hi |     tpr |   n_test_benign_in |   n_test_benign_out |
|:--------------------|----------:|---------:|---------------------:|--------:|-----------:|-----------:|--------:|-------------------:|--------------------:|
| gbdt                |   0.00738 |  0.03234 |              0.00693 | 4.718   |    4.03407 |    5.60245 | 0.76373 |            11844.3 |               32743 |
| iforest_benign_only |   0.0116  |  0.00875 |              0.01208 | 0.75675 |    0.5968  |    0.93639 | 0.00834 |            11844.3 |               32743 |

Per window (gradient boosting, test flows pooled over seeds, Wilson 95% CI):

|   window | start            | end              | label                  |   n_benign_test |     fpr |   ci_lo |   ci_hi |
|---------:|:-----------------|:-----------------|:-----------------------|----------------:|--------:|--------:|--------:|
|        0 | 2018-02-14 02:00 | 2018-02-14 03:35 | ssh-bruteforce         |            1126 | 0.0071  | 0.0036  | 0.01396 |
|        1 | 2018-02-14 10:30 | 2018-02-14 12:15 | ftp-bruteforce         |            1983 | 0.00151 | 0.00051 | 0.00444 |
|        2 | 2018-02-15 09:25 | 2018-02-15 10:00 | dos attacks-goldeneye  |             581 | 0.00516 | 0.00176 | 0.01507 |
|        3 | 2018-02-15 11:00 | 2018-02-15 11:45 | dos attacks-slowloris  |            2288 | 0.01005 | 0.00671 | 0.01504 |
|        4 | 2018-02-16 01:45 | 2018-02-16 01:50 | dos attacks-hulk       |            6740 | 0.00772 | 0.00589 | 0.0101  |
|        6 | 2018-02-20 01:10 | 2018-02-20 01:30 | ddos attacks-loic-http |            1960 | 0.00306 | 0.0014  | 0.00666 |
|        7 | 2018-02-20 10:10 | 2018-02-20 11:20 | ddos attacks-loic-http |           11704 | 0.00205 | 0.00138 | 0.00305 |
|       10 | 2018-02-22 10:55 | 2018-02-22 11:10 | brute force -web       |             321 | 0.00312 | 0.00055 | 0.01743 |
|       11 | 2018-02-23 02:05 | 2018-02-23 02:10 | brute force -xss       |             136 | 0       | 0       | 0.02747 |
|       12 | 2018-02-23 03:15 | 2018-02-23 03:20 | sql injection          |             109 | 0       | 0       | 0.03404 |
|       13 | 2018-02-23 10:10 | 2018-02-23 10:30 | brute force -web       |             649 | 0.00154 | 0.00027 | 0.00868 |
|       14 | 2018-02-28 01:40 | 2018-02-28 02:40 | infilteration          |             779 | 0.39923 | 0.36541 | 0.43404 |
|       15 | 2018-02-28 10:50 | 2018-02-28 12:05 | infilteration          |            1138 | 0.35589 | 0.3286  | 0.38415 |
|       16 | 2018-03-01 02:00 | 2018-03-01 03:40 | infilteration          |             310 | 0.24839 | 0.20356 | 0.29937 |
|       17 | 2018-03-01 09:55 | 2018-03-01 10:55 | infilteration          |             110 | 0.40909 | 0.32179 | 0.50253 |
|       18 | 2018-03-02 01:00 | 2018-03-02 03:55 | bot                    |            2241 | 0.00803 | 0.00509 | 0.01266 |
|       19 | 2018-03-02 10:10 | 2018-03-02 13:00 | bot                    |            3358 | 0.00476 | 0.00294 | 0.00773 |

## C. Counterfactual retraining

Same training attacks; benign training flows only inside the windows (IN), only outside (OUT), or at random (MIX); equal counts. Shared test set and shared benign validation set (threshold at 1% FPR).

### Split: blocked60min

Mean over 3 seed(s).

| arm   |   n_benign_train |   n_attack_train |   auroc_all |   auroc_vs_in |   auroc_vs_out |   tpr_at_val_thr |   fpr_in |   fpr_out |   n_test_benign_in |   n_test_benign_out |   n_test_attack |   auroc_all_sd |   tpr_at_val_thr_sd |   fpr_in_sd |   fpr_out_sd |
|:------|-----------------:|-----------------:|------------:|--------------:|---------------:|-----------------:|---------:|----------:|-------------------:|--------------------:|----------------:|---------------:|--------------------:|------------:|-------------:|
| IN    |            28886 |          69407.3 |      0.9064 |        0.8097 |         0.938  |           0.6473 |   0.1316 |    0.0108 |            28750.7 |             95861.3 |           65973 |         0.0812 |              0.2407 |      0.1869 |       0.0018 |
| MIX   |            28886 |          69407.3 |      0.8792 |        0.7847 |         0.9117 |           0.675  |   0.2093 |    0.0095 |            28750.7 |             95861.3 |           65973 |         0.1163 |              0.2212 |      0.1598 |       0.0021 |
| OUT   |            28886 |          69407.3 |      0.9165 |        0.8176 |         0.9504 |           0.6717 |   0.1348 |    0.0069 |            28750.7 |             95861.3 |           65973 |         0.0545 |              0.1712 |      0.2026 |       0.0058 |

### Split: random

Mean over 3 seed(s).

| arm   |   n_benign_train |   n_attack_train |   auroc_all |   auroc_vs_in |   auroc_vs_out |   tpr_at_val_thr |   fpr_in |   fpr_out |   n_test_benign_in |   n_test_benign_out |   n_test_attack |   auroc_all_sd |   tpr_at_val_thr_sd |   fpr_in_sd |   fpr_out_sd |
|:------|-----------------:|-----------------:|------------:|--------------:|---------------:|-----------------:|---------:|----------:|-------------------:|--------------------:|----------------:|---------------:|--------------------:|------------:|-------------:|
| IN    |          25997.3 |            68543 |      0.9888 |        0.9907 |         0.9882 |           0.953  |   0.013  |    0.0083 |              32419 |               99038 |           68543 |         0.0002 |              0.0007 |      0.0012 |       0.0006 |
| MIX   |          25997.3 |            68543 |      0.9891 |        0.9906 |         0.9886 |           0.9573 |   0.0227 |    0.0059 |              32419 |               99038 |           68543 |         0.0002 |              0.0001 |      0.0012 |       0.0011 |
| OUT   |          25997.3 |            68543 |      0.9853 |        0.9748 |         0.9887 |           0.935  |   0.0371 |    0.0002 |              32419 |               99038 |           68543 |         0      |              0.0085 |      0.0057 |       0.0002 |

## Windows

| start            | end              |   min |   n_attack | label                    |   labels |   n_benign |
|:-----------------|:-----------------|------:|-----------:|:-------------------------|---------:|-----------:|
| 2018-02-14 02:00 | 2018-02-14 03:35 |    95 |       9310 | ssh-bruteforce           |        1 |       3736 |
| 2018-02-14 10:30 | 2018-02-14 12:15 |   105 |       9579 | ftp-bruteforce           |        1 |      10030 |
| 2018-02-15 09:25 | 2018-02-15 10:00 |    35 |       2174 | dos attacks-goldeneye    |        1 |       4055 |
| 2018-02-15 11:00 | 2018-02-15 11:45 |    45 |        580 | dos attacks-slowloris    |        1 |       5115 |
| 2018-02-16 01:45 | 2018-02-16 01:50 |     5 |      23217 | dos attacks-hulk         |        1 |      22366 |
| 2018-02-16 10:10 | 2018-02-16 11:00 |    50 |       7103 | dos attacks-slowhttptest |        1 |          5 |
| 2018-02-20 01:10 | 2018-02-20 01:30 |    20 |         48 | ddos attacks-loic-http   |        1 |      13139 |
| 2018-02-20 10:10 | 2018-02-20 11:20 |    70 |      28475 | ddos attacks-loic-http   |        1 |      51161 |
| 2018-02-21 02:10 | 2018-02-21 02:35 |    25 |      34091 | ddos attack-hoic         |        1 |      17987 |
| 2018-02-21 10:05 | 2018-02-21 10:45 |    40 |         90 | ddos attack-loic-udp     |        1 |         56 |
| 2018-02-22 10:55 | 2018-02-22 11:10 |    15 |          6 | brute force -web         |        2 |       2273 |
| 2018-02-23 02:05 | 2018-02-23 02:10 |     5 |          2 | brute force -xss         |        1 |        410 |
| 2018-02-23 03:15 | 2018-02-23 03:20 |     5 |          2 | sql injection            |        1 |        391 |
| 2018-02-23 10:10 | 2018-02-23 10:30 |    20 |         13 | brute force -web         |        1 |       2132 |
| 2018-02-28 01:40 | 2018-02-28 02:40 |    60 |       1295 | infilteration            |        1 |       3024 |
| 2018-02-28 10:50 | 2018-02-28 12:05 |    75 |       2105 | infilteration            |        1 |       4161 |
| 2018-03-01 02:00 | 2018-03-01 03:40 |   100 |       2603 | infilteration            |        1 |       1214 |
| 2018-03-01 09:55 | 2018-03-01 10:55 |    60 |       2019 | infilteration            |        1 |        761 |
| 2018-03-02 01:00 | 2018-03-02 03:55 |   175 |       7031 | bot                      |        1 |      11473 |
| 2018-03-02 10:10 | 2018-03-02 13:00 |   170 |       7326 | bot                      |        1 |      12570 |
