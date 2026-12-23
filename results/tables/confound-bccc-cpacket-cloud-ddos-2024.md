# Schedule confounding: Cloud-DDoS-2024 (BCCC, NTLFlowLyzer)

31,989 flows (11,325 attack), 300 features; view: fixed (epoch -> 0 in T2 suspect columns) (packets_iat_mean, packet_iat_max, packet_iat_min, packet_iat_total, packets_iat_median, packets_iat_mode, fwd_packets_iat_mean, fwd_packets_iat_max, fwd_packets_iat_min, fwd_packets_iat_total, fwd_packets_iat_median, fwd_packets_iat_mode, bwd_packets_iat_mean, bwd_packets_iat_max, bwd_packets_iat_min, bwd_packets_iat_total, bwd_packets_iat_median, bwd_packets_iat_mode).
3 attack windows (5-min bins with >= 2 attack flows, gaps up to one bin merged); **16.8% of benign flows fall inside them**. Seeds [0, 1, 2]; at most 200,000 flows per classifier. Timing {'prep': 0.1, 'A': 74.4, 'B': 11.8, 'C': 27.8} s.

## A. Benign inside vs. outside the attack windows (fixed features)

Gradient boosting, random half split; AUROC 0.5 = no difference. Placebo = the same windows moved to random attack-free times, hour matched: what ordinary drift gives.

| comparison | AUROC mean | min | max | runs | n inside | n control | note |
|---|---|---|---|---|---|---|---|
| (a) all other benign | 0.904 | 0.903 | 0.904 | 3 | 3465 | 17199 |  |
| (b) hour-of-day matched | 0.919 | 0.913 | 0.928 | 3 | 3429 | 3429 |  |
| (c) adjacent (+/- 60 min), hour matched |  |  |  | 0 |  |  | 3 of 3: fewer than 200 flows on one side |
| placebo windows, hour matched | 0.724 | 0.602 | 0.772 | 9 | 3863 | 3863 |  |

Specific to the attack windows ((b) minus placebo): **0.196**

Top single features (AUROC, hour matched): `ack_flag_counts` 0.739, `syn_flag_percentage_in_total` 0.271, `cov_header_bytes` 0.723, `ack_flag_percentage_in_total` 0.722, `variance_header_bytes` 0.72

## A'. Same, features as released (compare T4 in the audit)

Gradient boosting, random half split; AUROC 0.5 = no difference. Placebo = the same windows moved to random attack-free times, hour matched: what ordinary drift gives.

| comparison | AUROC mean | min | max | runs | n inside | n control | note |
|---|---|---|---|---|---|---|---|
| (a) all other benign | 0.989 | 0.989 | 0.989 | 1 | 3465 | 17199 |  |
| (b) hour-of-day matched | 0.992 | 0.992 | 0.992 | 1 | 3429 | 3429 |  |
| (c) adjacent (+/- 60 min), hour matched |  |  |  | 0 |  |  | 1 of 1: fewer than 200 flows on one side |
| placebo windows, hour matched | 0.978 | 0.978 | 0.978 | 1 | 3863 | 3863 |  |

Specific to the attack windows ((b) minus placebo): **0.014**

Top single features (AUROC, hour matched): `ack_flag_counts` 0.739, `syn_flag_percentage_in_total` 0.271, `cov_header_bytes` 0.723, `ack_flag_percentage_in_total` 0.722, `variance_header_bytes` 0.72

## B. Benign false-positive rate inside vs. outside the windows

Threshold at 1% FPR on benign validation flows. `iforest_benign_only` never sees an attack label: if it shows the same ratio, the in-window benign traffic is unusual in itself.

### Split: random

Mean over 3 seed(s); ratio CI = 95% bootstrap over benign test flows (mean of seeds).

| model               |   fpr_out |   fpr_in |   fpr_out_same_hours |   ratio |   ratio_lo |   ratio_hi |     tpr |   n_test_benign_in |   n_test_benign_out |
|:--------------------|----------:|---------:|---------------------:|--------:|-----------:|-----------:|--------:|-------------------:|--------------------:|
| gbdt                |   0.00341 |  0.01371 |              0.00341 | 4.04362 |    2.26102 |    7.15089 | 0.89028 |            1728.33 |             8603.67 |
| iforest_benign_only |   0.00988 |  0.02101 |              0.00989 | 2.13716 |    1.38636 |    3.0462  | 0.00147 |            1728.33 |             8603.67 |

Per window (gradient boosting, test flows pooled over seeds, Wilson 95% CI):

|   window | start            | end              | label                   |   n_benign_test |     fpr |   ci_lo |   ci_hi |
|---------:|:-----------------|:-----------------|:------------------------|----------------:|--------:|--------:|--------:|
|        0 | 2023-12-18 08:56 | 2023-12-18 12:01 | attack-tcp-bypass-v1    |            2108 | 0.01281 | 0.00882 | 0.01857 |
|        1 | 2023-12-18 12:56 | 2023-12-18 16:01 | attack-tcp-flag-ack     |            1943 | 0.0139  | 0.00957 | 0.02014 |
|        2 | 2023-12-19 08:56 | 2023-12-19 11:31 | attack-tcp-flag-syn-tfo |            1134 | 0.01499 | 0.00938 | 0.02388 |

### Split: blocked60min

Mean over 3 seed(s); ratio CI = 95% bootstrap over benign test flows (mean of seeds).

| model               |   fpr_out |   fpr_in |   fpr_out_same_hours |   ratio |   ratio_lo |   ratio_hi |     tpr |   n_test_benign_in |   n_test_benign_out |
|:--------------------|----------:|---------:|---------------------:|--------:|-----------:|-----------:|--------:|-------------------:|--------------------:|
| gbdt                |   0.00256 |  0.01651 |              0.00256 | 6.84474 |    3.74618 |   13.305   | 0.2031  |               1854 |                7859 |
| iforest_benign_only |   0.00855 |  0.01959 |              0.00855 | 2.3098  |    1.42268 |    3.47479 | 0.00086 |               1854 |                7859 |

Per window (gradient boosting, test flows pooled over seeds, Wilson 95% CI):

|   window | start            | end              | label                   |   n_benign_test |     fpr |   ci_lo |   ci_hi |
|---------:|:-----------------|:-----------------|:------------------------|----------------:|--------:|--------:|--------:|
|        0 | 2023-12-18 08:56 | 2023-12-18 12:01 | attack-tcp-bypass-v1    |            3638 | 0.01649 | 0.01283 | 0.02117 |
|        1 | 2023-12-18 12:56 | 2023-12-18 16:01 | attack-tcp-flag-ack     |             878 | 0.01822 | 0.01125 | 0.0294  |
|        2 | 2023-12-19 08:56 | 2023-12-19 11:31 | attack-tcp-flag-syn-tfo |            1046 | 0.01338 | 0.00799 | 0.02234 |

## C. Counterfactual retraining

Same training attacks; benign training flows only inside the windows (IN), only outside (OUT), or at random (MIX); equal counts. Shared test set and shared benign validation set (threshold at 1% FPR).

### Split: blocked60min

Mean over 3 seed(s).

| arm   |   n_benign_train |   n_attack_train |   auroc_all |   auroc_vs_in |   auroc_vs_out |   tpr_at_val_thr |   fpr_in |   fpr_out |   n_test_benign_in |   n_test_benign_out |   n_test_attack |   auroc_all_sd |   tpr_at_val_thr_sd |   fpr_in_sd |   fpr_out_sd |
|:------|-----------------:|-----------------:|------------:|--------------:|---------------:|-----------------:|---------:|----------:|-------------------:|--------------------:|----------------:|---------------:|--------------------:|------------:|-------------:|
| IN    |             1277 |             2384 |      0.9174 |        0.9881 |         0.8982 |           0.1833 |   0.0014 |    0.0051 |               1854 |                7859 |            8941 |         0.0536 |              0.0164 |      0.0015 |       0.0071 |
| MIX   |             1277 |             2384 |      0.6502 |        0.6181 |         0.6584 |           0.2036 |   0.0265 |    0.0068 |               1854 |                7859 |            8941 |         0.006  |              0.0239 |      0.005  |       0.0009 |
| OUT   |             1277 |             2384 |      0.6248 |        0.5568 |         0.6403 |           0.2036 |   0.0309 |    0.0047 |               1854 |                7859 |            8941 |         0.0394 |              0.0249 |      0.0072 |       0.0023 |

### Split: random

Mean over 3 seed(s).

| arm   |   n_benign_train |   n_attack_train |   auroc_all |   auroc_vs_in |   auroc_vs_out |   tpr_at_val_thr |   fpr_in |   fpr_out |   n_test_benign_in |   n_test_benign_out |   n_test_attack |   auroc_all_sd |   tpr_at_val_thr_sd |   fpr_in_sd |   fpr_out_sd |
|:------|-----------------:|-----------------:|------------:|--------------:|---------------:|-----------------:|---------:|----------:|-------------------:|--------------------:|----------------:|---------------:|--------------------:|------------:|-------------:|
| IN    |          1384.67 |             5662 |      0.9594 |        0.988  |         0.9536 |           0.8583 |   0.0019 |    0.0067 |            1728.33 |             8603.67 |            5663 |         0.0034 |              0.0148 |      0.0014 |       0.0006 |
| MIX   |          1384.67 |             5662 |      0.9842 |        0.9795 |         0.9852 |           0.8946 |   0.0293 |    0.0077 |            1728.33 |             8603.67 |            5663 |         0.0017 |              0.0027 |      0.0024 |       0.0031 |
| OUT   |          1384.67 |             5662 |      0.9826 |        0.9707 |         0.985  |           0.8913 |   0.0323 |    0.0055 |            1728.33 |             8603.67 |            5663 |         0.0004 |              0.003  |      0.0066 |       0.0005 |

## Windows

| start            | end              |   min |   n_attack | label                   |   labels |   n_benign |
|:-----------------|:-----------------|------:|-----------:|:------------------------|---------:|-----------:|
| 2023-12-18 08:56 | 2023-12-18 12:01 |   185 |       8526 | attack-tcp-bypass-v1    |        6 |       1408 |
| 2023-12-18 12:56 | 2023-12-18 16:01 |   185 |       2388 | attack-tcp-flag-ack     |        6 |       1300 |
| 2023-12-19 08:56 | 2023-12-19 11:31 |   155 |        411 | attack-tcp-flag-syn-tfo |        5 |        757 |
