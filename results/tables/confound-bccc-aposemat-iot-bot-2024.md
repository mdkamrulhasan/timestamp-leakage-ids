# Schedule confounding: Aposemat IoT-Bot-2024 (BCCC)

5,299,836 flows (4,073,657 attack), 286 features; view: fixed (epoch -> 0 in T2 suspect columns) (packets_iat_mean, packet_iat_max, packet_iat_min, packet_iat_total, packets_iat_median, packets_iat_mode, fwd_packets_iat_mean, fwd_packets_iat_max, fwd_packets_iat_min, fwd_packets_iat_total, fwd_packets_iat_median, fwd_packets_iat_mode).
12 attack windows (5-min bins with >= 2 attack flows, gaps up to one bin merged); **84.2% of benign flows fall inside them**. Seeds [0, 1, 2]; at most 200,000 flows per classifier. Timing {'prep': 25.4, 'A': 260.4, 'B': 52.6, 'C': 100.5} s.

## A. Benign inside vs. outside the attack windows (fixed features)

Gradient boosting, random half split; AUROC 0.5 = no difference. Placebo = the same windows moved to random attack-free times, hour matched: what ordinary drift gives.

| comparison | AUROC mean | min | max | runs | n inside | n control | note |
|---|---|---|---|---|---|---|---|
| (a) all other benign | 0.999 | 0.999 | 0.999 | 3 | 100000 | 100000 |  |
| (b) hour-of-day matched | 0.965 | 0.964 | 0.965 | 3 | 26898 | 26898 |  |
| (c) adjacent (+/- 60 min), hour matched | 0.647 | 0.645 | 0.650 | 3 | 3496 | 3496 |  |
| placebo windows, hour matched | 0.832 | 0.675 | 0.981 | 9 | 2346 | 2346 |  |

Specific to the attack windows ((b) minus placebo): **0.133**

Top single features (AUROC, hour matched): `median_packets_delta_time` 0.214, `median_fwd_packets_delta_time` 0.214, `packet_iat_total` 0.214, `duration` 0.214, `packets_iat_mean` 0.214

## A'. Same, features as released (compare T4 in the audit)

Gradient boosting, random half split; AUROC 0.5 = no difference. Placebo = the same windows moved to random attack-free times, hour matched: what ordinary drift gives.

| comparison | AUROC mean | min | max | runs | n inside | n control | note |
|---|---|---|---|---|---|---|---|
| (a) all other benign | 0.999 | 0.999 | 0.999 | 1 | 100000 | 100000 |  |
| (b) hour-of-day matched | 0.965 | 0.965 | 0.965 | 1 | 26898 | 26898 |  |
| (c) adjacent (+/- 60 min), hour matched | 0.648 | 0.648 | 0.648 | 1 | 3496 | 3496 |  |
| placebo windows, hour matched | 0.877 | 0.877 | 0.877 | 1 | 2346 | 2346 |  |

Specific to the attack windows ((b) minus placebo): **0.087**

Top single features (AUROC, hour matched): `packets_iat_median` 0.901, `packet_iat_min` 0.901, `packets_iat_mode` 0.901, `fwd_packets_iat_median` 0.901, `fwd_packets_iat_min` 0.901

## B. Benign false-positive rate inside vs. outside the windows

Threshold at 1% FPR on benign validation flows. `iforest_benign_only` never sees an attack label: if it shows the same ratio, the in-window benign traffic is unusual in itself.

### Split: random

Mean over 3 seed(s); ratio CI = 95% bootstrap over benign test flows (mean of seeds).

| model               |   fpr_out |   fpr_in |   fpr_out_same_hours |   ratio |   ratio_lo |   ratio_hi |     tpr |   n_test_benign_in |   n_test_benign_out |
|:--------------------|----------:|---------:|---------------------:|--------:|-----------:|-----------:|--------:|-------------------:|--------------------:|
| gbdt                |   0.0262  |  0.00058 |              0.0311  | 0.02282 |    0.01382 |    0.03404 | 0.99998 |            42109.3 |             7890.67 |
| iforest_benign_only |   0.06725 |  0.00041 |              0.07593 | 0.0062  |    0.00351 |    0.00949 | 0.01719 |            42109.3 |             7890.67 |

Per window (gradient boosting, test flows pooled over seeds, Wilson 95% CI):

|   window | start            | end              | label   |   n_benign_test |     fpr |   ci_lo |   ci_hi |
|---------:|:-----------------|:-----------------|:--------|----------------:|--------:|--------:|--------:|
|        0 | 2018-12-21 23:03 | 2018-12-21 23:13 | mirai   |             150 | 0.22667 | 0.16698 | 0.3     |
|        1 | 2018-12-22 05:03 | 2018-12-22 05:08 | mirai   |             104 | 0.20192 | 0.13603 | 0.28905 |
|        2 | 2018-12-22 05:53 | 2018-12-22 06:08 | mirai   |             263 | 0.03042 | 0.01549 | 0.05887 |
|        3 | 2019-01-10 13:23 | 2019-01-10 14:28 | mirai   |          125802 | 1e-05   | 0       | 5e-05   |
|        4 | 2019-02-28 13:13 | 2019-02-28 23:03 | mirai   |               9 | 1       | 0.70085 | 1       |

### Split: blocked60min

Mean over 3 seed(s); ratio CI = 95% bootstrap over benign test flows (mean of seeds).

| model               |   fpr_out |   fpr_in |   fpr_out_same_hours |    ratio |   ratio_lo |   ratio_hi |     tpr |   n_test_benign_in |   n_test_benign_out |
|:--------------------|----------:|---------:|---------------------:|---------:|-----------:|-----------:|--------:|-------------------:|--------------------:|
| gbdt                |   0.03619 |  0.30556 |              0.04408 | 22.8101  |   18.4233  |   28.9973  | 0.87931 |              35560 |                6796 |
| iforest_benign_only |   0.05343 |  0.03089 |              0.0642  |  0.41546 |    0.25322 |    0.58996 | 0.01768 |              35560 |                6796 |

Per window (gradient boosting, test flows pooled over seeds, Wilson 95% CI):

|   window | start            | end              | label   |   n_benign_test |     fpr |   ci_lo |   ci_hi |
|---------:|:-----------------|:-----------------|:--------|----------------:|--------:|--------:|--------:|
|        1 | 2018-12-22 05:03 | 2018-12-22 05:08 | mirai   |             118 | 0.21186 | 0.14782 | 0.29407 |
|        2 | 2018-12-22 05:53 | 2018-12-22 06:08 | mirai   |             172 | 0.11628 | 0.07655 | 0.17278 |
|        3 | 2019-01-10 13:23 | 2019-01-10 14:28 | mirai   |          106380 | 0.58238 | 0.57942 | 0.58534 |
|        4 | 2019-02-28 13:13 | 2019-02-28 23:03 | mirai   |               9 | 1       | 0.70085 | 1       |
|        7 | 2019-03-08 13:43 | 2019-03-08 18:43 | mirai   |               1 | 1       | 0.20654 | 1       |

## C. Counterfactual retraining

Same training attacks; benign training flows only inside the windows (IN), only outside (OUT), or at random (MIX); equal counts. Shared test set and shared benign validation set (threshold at 1% FPR).

### Split: blocked60min

Mean over 3 seed(s).

| arm   |   n_benign_train |   n_attack_train |   auroc_all |   auroc_vs_in |   auroc_vs_out |   tpr_at_val_thr |   fpr_in |   fpr_out |   n_test_benign_in |   n_test_benign_out |   n_test_attack |   auroc_all_sd |   tpr_at_val_thr_sd |   fpr_in_sd |   fpr_out_sd |
|:------|-----------------:|-----------------:|------------:|--------------:|---------------:|-----------------:|---------:|----------:|-------------------:|--------------------:|----------------:|---------------:|--------------------:|------------:|-------------:|
| IN    |            10131 |          80435.7 |      0.8055 |        0.7647 |         0.9375 |           0.7923 |   0.2696 |    0.042  |            59440.3 |             13605.3 |         82919.7 |         0.237  |              0.2071 |      0.2767 |       0.033  |
| MIX   |            10131 |          80435.7 |      0.8631 |        0.8391 |         0.9838 |           0.8106 |   0.2987 |    0.0491 |            59440.3 |             13605.3 |         82919.7 |         0.2226 |              0.1804 |      0.3077 |       0.0338 |
| OUT   |            10131 |          80435.7 |      0.8113 |        0.7353 |         0.9903 |           0.3046 |   0.2669 |    0.0049 |            59440.3 |             13605.3 |         82919.7 |         0.2086 |              0.4915 |      0.4623 |       0.0084 |

### Split: random

Mean over 3 seed(s).

| arm   |   n_benign_train |   n_attack_train |   auroc_all |   auroc_vs_in |   auroc_vs_out |   tpr_at_val_thr |   fpr_in |   fpr_out |   n_test_benign_in |   n_test_benign_out |   n_test_attack |   auroc_all_sd |   tpr_at_val_thr_sd |   fpr_in_sd |   fpr_out_sd |
|:------|-----------------:|-----------------:|------------:|--------------:|---------------:|-----------------:|---------:|----------:|-------------------:|--------------------:|----------------:|---------------:|--------------------:|------------:|-------------:|
| IN    |          12663.7 |           100000 |      0.9999 |        1      |         0.9996 |           1      |   0.0004 |    0.0435 |              84274 |               15726 |          100000 |         0.0001 |              0      |      0.0002 |       0.0235 |
| MIX   |          12663.7 |           100000 |      1      |        1      |         1      |           1      |   0.0006 |    0.0443 |              84274 |               15726 |          100000 |         0      |              0      |      0.0002 |       0.0228 |
| OUT   |          12663.7 |           100000 |      0.5987 |        0.5238 |         1      |           0.0808 |   0      |    0      |              84274 |               15726 |          100000 |         0.039  |              0.0462 |      0      |       0      |

## Windows

| start            | end              |   min |   n_attack | label   |   labels |   n_benign |
|:-----------------|:-----------------|------:|-----------:|:--------|---------:|-----------:|
| 2018-12-21 23:03 | 2018-12-21 23:13 |    10 |     111405 | mirai   |        1 |       1239 |
| 2018-12-22 05:03 | 2018-12-22 05:08 |     5 |     238813 | mirai   |        1 |        751 |
| 2018-12-22 05:53 | 2018-12-22 06:08 |    15 |          4 | mirai   |        1 |       2224 |
| 2019-01-10 13:23 | 2019-01-10 14:28 |    65 |    2333386 | mirai   |        1 |    1028767 |
| 2019-02-28 13:13 | 2019-02-28 23:03 |   590 |     345307 | mirai   |        1 |         81 |
| 2019-03-08 07:23 | 2019-03-08 08:38 |    75 |      64869 | mirai   |        1 |          0 |
| 2019-03-08 08:48 | 2019-03-08 12:38 |   230 |     252095 | mirai   |        1 |          0 |
| 2019-03-08 13:43 | 2019-03-08 18:43 |   300 |     328360 | mirai   |        1 |          2 |
| 2019-03-08 18:53 | 2019-03-09 03:33 |   520 |     218656 | mirai   |        1 |          1 |
| 2019-03-09 03:43 | 2019-03-09 07:28 |   225 |       1183 | mirai   |        1 |          0 |
| 2019-09-19 20:58 | 2019-09-19 21:03 |     5 |          2 | gagfyt  |        1 |          0 |
| 2019-09-20 18:18 | 2019-09-20 18:33 |    15 |     179311 | gagfyt  |        1 |          0 |
