# Schedule confounding: CIC-IDS2017 (BCCC, NTLFlowLyzer)

122,088 flows (32,573 attack), 110 features; view: fixed (epoch -> 0 in T2 suspect columns) (packets_iat_mean, packet_iat_max, packet_iat_min, packet_iat_total, fwd_packets_iat_mean, fwd_packets_iat_max, fwd_packets_iat_min, fwd_packets_iat_total, bwd_packets_iat_mean, bwd_packets_iat_max, bwd_packets_iat_min, bwd_packets_iat_total).
8 attack windows (5-min bins with >= 2 attack flows, gaps up to one bin merged); **32.2% of benign flows fall inside them**. Seeds [0, 1, 2]; at most 200,000 flows per classifier. Timing {'prep': 0.4, 'A': 18.8, 'B': 33.7, 'C': 44.5} s.

## A. Benign inside vs. outside the attack windows (fixed features)

Gradient boosting, random half split; AUROC 0.5 = no difference. Placebo = the same windows moved to random attack-free times, hour matched: what ordinary drift gives.

| comparison | AUROC mean | min | max | runs | n inside | n control | note |
|---|---|---|---|---|---|---|---|
| (a) all other benign | 0.599 | 0.597 | 0.601 | 3 | 28849 | 60665 |  |
| (b) hour-of-day matched | 0.591 | 0.590 | 0.594 | 3 | 28230 | 28230 |  |
| (c) adjacent (+/- 60 min), hour matched | 0.575 | 0.574 | 0.576 | 3 | 16980 | 16980 |  |
| placebo windows, hour matched | 0.575 | 0.537 | 0.609 | 9 | 15141 | 15141 |  |

Specific to the attack windows ((b) minus placebo): **0.016**

Top single features (AUROC, hour matched): `bytes_rate` 0.516, `fwd_bytes_rate` 0.516, `fwd_packets_rate` 0.513, `min_header_bytes` 0.488, `max_header_bytes` 0.488

## A'. Same, features as released (compare T4 in the audit)

Gradient boosting, random half split; AUROC 0.5 = no difference. Placebo = the same windows moved to random attack-free times, hour matched: what ordinary drift gives.

| comparison | AUROC mean | min | max | runs | n inside | n control | note |
|---|---|---|---|---|---|---|---|
| (a) all other benign | 0.824 | 0.824 | 0.824 | 1 | 28849 | 60665 |  |
| (b) hour-of-day matched | 0.813 | 0.813 | 0.813 | 1 | 28230 | 28230 |  |
| (c) adjacent (+/- 60 min), hour matched | 0.801 | 0.801 | 0.801 | 1 | 16980 | 16980 |  |
| placebo windows, hour matched | 0.811 | 0.811 | 0.811 | 1 | 15141 | 15141 |  |

Specific to the attack windows ((b) minus placebo): **0.001**

Top single features (AUROC, hour matched): `bwd_packets_iat_min` 0.531, `bwd_packets_iat_mean` 0.528, `bwd_packets_iat_total` 0.528, `bwd_packets_iat_max` 0.527, `fwd_packets_iat_min` 0.521

## B. Benign false-positive rate inside vs. outside the windows

Threshold at 1% FPR on benign validation flows. `iforest_benign_only` never sees an attack label: if it shows the same ratio, the in-window benign traffic is unusual in itself.

### Split: random

Mean over 3 seed(s); ratio CI = 95% bootstrap over benign test flows (mean of seeds).

| model               |   fpr_out |   fpr_in |   fpr_out_same_hours |   ratio |   ratio_lo |   ratio_hi |     tpr |   n_test_benign_in |   n_test_benign_out |
|:--------------------|----------:|---------:|---------------------:|--------:|-----------:|-----------:|--------:|-------------------:|--------------------:|
| gbdt                |   0.00055 |  0.00086 |              0.00056 | 1.74057 |    0.77255 |    3.87659 | 0.78429 |              14400 |               30357 |
| iforest_benign_only |   0.00975 |  0.01111 |              0.00963 | 1.13972 |    0.93415 |    1.37927 | 0.00174 |              14400 |               30357 |

Per window (gradient boosting, test flows pooled over seeds, Wilson 95% CI):

|   window | start            | end              | label           |   n_benign_test |     fpr |    ci_lo |   ci_hi |
|---------:|:-----------------|:-----------------|:----------------|----------------:|--------:|---------:|--------:|
|        0 | 2017-07-04 08:16 | 2017-07-04 09:21 | ftp-patator     |            5866 | 0.00017 |  3e-05   | 0.00097 |
|        1 | 2017-07-04 13:06 | 2017-07-04 14:11 | ssh-patator     |            4790 | 0.00209 |  0.00113 | 0.00384 |
|        2 | 2017-07-05 08:46 | 2017-07-05 10:31 | dos_hulk        |            7221 | 0.00111 |  0.00056 | 0.00218 |
|        3 | 2017-07-06 08:21 | 2017-07-06 09:01 | web_brute_force |            2851 | 0.00105 |  0.00036 | 0.00309 |
|        4 | 2017-07-06 09:11 | 2017-07-06 09:41 | web_xss         |            1448 | 0.00138 |  0.00038 | 0.00502 |
|        5 | 2017-07-07 09:01 | 2017-07-07 09:11 | botnet_ares     |            1022 | 0.00098 |  0.00017 | 0.00552 |
|        6 | 2017-07-07 09:21 | 2017-07-07 15:16 | port_scan       |           19721 | 0.00061 |  0.00035 | 0.00106 |
|        7 | 2017-07-07 15:56 | 2017-07-07 16:01 | botnet_ares     |             281 | 0       | -0       | 0.01349 |

### Split: blocked60min

Mean over 3 seed(s); ratio CI = 95% bootstrap over benign test flows (mean of seeds).

| model               |   fpr_out |   fpr_in |   fpr_out_same_hours |   ratio |   ratio_lo |   ratio_hi |     tpr |   n_test_benign_in |   n_test_benign_out |
|:--------------------|----------:|---------:|---------------------:|--------:|-----------:|-----------:|--------:|-------------------:|--------------------:|
| gbdt                |   0.00215 |  0.00266 |              0.00217 | 1.66459 |    0.78492 |    4.22532 | 0.60058 |              12352 |             26795.3 |
| iforest_benign_only |   0.00858 |  0.00848 |              0.00844 | 0.98606 |    0.76997 |    1.25546 | 0.00116 |              12352 |             26795.3 |

Per window (gradient boosting, test flows pooled over seeds, Wilson 95% CI):

|   window | start            | end              | label           |   n_benign_test |     fpr |   ci_lo |   ci_hi |
|---------:|:-----------------|:-----------------|:----------------|----------------:|--------:|--------:|--------:|
|        0 | 2017-07-04 08:16 | 2017-07-04 09:21 | ftp-patator     |            2424 | 0.00041 | 7e-05   | 0.00233 |
|        1 | 2017-07-04 13:06 | 2017-07-04 14:11 | ssh-patator     |            5844 | 0.00462 | 0.00318 | 0.00671 |
|        2 | 2017-07-05 08:46 | 2017-07-05 10:31 | dos_hulk        |            8162 | 0.00466 | 0.00339 | 0.00638 |
|        3 | 2017-07-06 08:21 | 2017-07-06 09:01 | web_brute_force |            1893 | 0.00053 | 9e-05   | 0.00299 |
|        4 | 2017-07-06 09:11 | 2017-07-06 09:41 | web_xss         |             968 | 0       | 0       | 0.00395 |
|        6 | 2017-07-07 09:21 | 2017-07-07 15:16 | port_scan       |           17578 | 0.00228 | 0.00167 | 0.0031  |
|        7 | 2017-07-07 15:56 | 2017-07-07 16:01 | botnet_ares     |             187 | 0       | 0       | 0.02013 |

## C. Counterfactual retraining

Same training attacks; benign training flows only inside the windows (IN), only outside (OUT), or at random (MIX); equal counts. Shared test set and shared benign validation set (threshold at 1% FPR).

### Split: blocked60min

Mean over 3 seed(s).

| arm   |   n_benign_train |   n_attack_train |   auroc_all |   auroc_vs_in |   auroc_vs_out |   tpr_at_val_thr |   fpr_in |   fpr_out |   n_test_benign_in |   n_test_benign_out |   n_test_attack |   auroc_all_sd |   tpr_at_val_thr_sd |   fpr_in_sd |   fpr_out_sd |
|:------|-----------------:|-----------------:|------------:|--------------:|---------------:|-----------------:|---------:|----------:|-------------------:|--------------------:|----------------:|---------------:|--------------------:|------------:|-------------:|
| IN    |          13167.3 |          17934.7 |      0.9742 |        0.9757 |         0.9733 |           0.6808 |   0.0028 |    0.0038 |              12352 |             26795.3 |         14638.3 |         0.0129 |              0.11   |      0.0031 |       0.0022 |
| MIX   |          13167.3 |          17934.7 |      0.9684 |        0.9703 |         0.9673 |           0.6033 |   0.003  |    0.0031 |              12352 |             26795.3 |         14638.3 |         0.0221 |              0.2212 |      0.0036 |       0.0029 |
| OUT   |          13167.3 |          17934.7 |      0.9713 |        0.9717 |         0.971  |           0.6506 |   0.007  |    0.0032 |              12352 |             26795.3 |         14638.3 |         0.0163 |              0.1482 |      0.0098 |       0.0029 |

### Split: random

Mean over 3 seed(s).

| arm   |   n_benign_train |   n_attack_train |   auroc_all |   auroc_vs_in |   auroc_vs_out |   tpr_at_val_thr |   fpr_in |   fpr_out |   n_test_benign_in |   n_test_benign_out |   n_test_attack |   auroc_all_sd |   tpr_at_val_thr_sd |   fpr_in_sd |   fpr_out_sd |
|:------|-----------------:|-----------------:|------------:|--------------:|---------------:|-----------------:|---------:|----------:|-------------------:|--------------------:|----------------:|---------------:|--------------------:|------------:|-------------:|
| IN    |          11585.3 |            16286 |      0.9948 |        0.996  |         0.9942 |           0.784  |   0.0011 |     0.001 |              14400 |               30357 |           16287 |         0.0001 |              0.0023 |      0.0004 |       0.0006 |
| MIX   |          11585.3 |            16286 |      0.9947 |        0.9959 |         0.9942 |           0.7832 |   0.0011 |     0.001 |              14400 |               30357 |           16287 |         0.0001 |              0.0007 |      0.0001 |       0.0003 |
| OUT   |          11585.3 |            16286 |      0.9948 |        0.9959 |         0.9942 |           0.7842 |   0.0013 |     0.001 |              14400 |               30357 |           16287 |         0.0002 |              0.0017 |      0.0007 |       0.0005 |

## Windows

| start            | end              |   min |   n_attack | label           |   labels |   n_benign |
|:-----------------|:-----------------|------:|-----------:|:----------------|---------:|-----------:|
| 2017-07-04 08:16 | 2017-07-04 09:21 |    65 |        470 | ftp-patator     |        1 |       3885 |
| 2017-07-04 13:06 | 2017-07-04 14:11 |    65 |        289 | ssh-patator     |        1 |       3196 |
| 2017-07-05 08:46 | 2017-07-05 10:31 |   105 |      18508 | dos_hulk        |        4 |       4827 |
| 2017-07-06 08:21 | 2017-07-06 09:01 |    40 |        140 | web_brute_force |        1 |       1893 |
| 2017-07-06 09:11 | 2017-07-06 09:41 |    30 |         67 | web_xss         |        2 |        968 |
| 2017-07-07 09:01 | 2017-07-07 09:11 |    10 |          9 | botnet_ares     |        1 |        700 |
| 2017-07-07 09:21 | 2017-07-07 15:16 |   355 |      13082 | port_scan       |        3 |      13193 |
| 2017-07-07 15:56 | 2017-07-07 16:01 |     5 |          2 | botnet_ares     |        1 |        187 |
