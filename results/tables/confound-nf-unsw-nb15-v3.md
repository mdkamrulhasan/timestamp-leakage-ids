# Schedule confounding: NF-UNSW-NB15-v3 (NetFlow v3)

118,280 flows (6,393 attack), 47 features; view: as released (no T2 suspect columns).
2 attack windows (5-min bins with >= 2 attack flows, gaps up to one bin merged); **57.9% of benign flows fall inside them**. Seeds [0, 1, 2]; at most 200,000 flows per classifier. Timing {'prep': 0.1, 'A': 19.6, 'B': 23.9, 'C': 18.7} s.

## A. Benign inside vs. outside the attack windows (fixed features)

Gradient boosting, random half split; AUROC 0.5 = no difference. Placebo = the same windows moved to random attack-free times, hour matched: what ordinary drift gives.

| comparison | AUROC mean | min | max | runs | n inside | n control | note |
|---|---|---|---|---|---|---|---|
| (a) all other benign | 0.581 | 0.579 | 0.584 | 3 | 64775 | 47112 |  |
| (b) hour-of-day matched | 0.750 | 0.749 | 0.752 | 3 | 2682 | 2682 |  |
| (c) adjacent (+/- 60 min), hour matched | 0.703 | 0.698 | 0.707 | 3 | 820 | 820 |  |
| placebo windows, hour matched | 0.725 | 0.646 | 0.799 | 8 | 2137 | 2137 | 1 of 9: fewer than 200 flows on one side |

Specific to the attack windows ((b) minus placebo): **0.025**

Top single features (AUROC, hour matched): `num_pkts_256_to_512_bytes` 0.538, `dst_to_src_iat_avg` 0.462, `src_to_dst_iat_max` 0.463, `l7_proto` 0.534, `src_to_dst_avg_throughput` 0.534

## B. Benign false-positive rate inside vs. outside the windows

Threshold at 1% FPR on benign validation flows. `iforest_benign_only` never sees an attack label: if it shows the same ratio, the in-window benign traffic is unusual in itself.

### Split: random

Mean over 3 seed(s); ratio CI = 95% bootstrap over benign test flows (mean of seeds).

| model               |   fpr_out |   fpr_in |   fpr_out_same_hours |   ratio |   ratio_lo |   ratio_hi |     tpr |   n_test_benign_in |   n_test_benign_out |
|:--------------------|----------:|---------:|---------------------:|--------:|-----------:|-----------:|--------:|-------------------:|--------------------:|
| gbdt                |   0.00729 |  0.01132 |              0.00903 | 1.61837 |    1.36188 |    1.94025 | 0.9999  |            32420.7 |               23523 |
| iforest_benign_only |   0.0093  |  0.0117  |              0.00808 | 1.2601  |    1.0613  |    1.49654 | 0.00615 |            32420.7 |               23523 |

Per window (gradient boosting, test flows pooled over seeds, Wilson 95% CI):

|   window | start            | end              | label    |   n_benign_test |     fpr |   ci_lo |   ci_hi |
|---------:|:-----------------|:-----------------|:---------|----------------:|--------:|--------:|--------:|
|        0 | 2015-01-22 11:50 | 2015-01-22 13:50 | fuzzers  |           13126 | 0.01227 | 0.01052 | 0.0143  |
|        1 | 2015-02-18 00:20 | 2015-02-18 12:30 | exploits |           84136 | 0.01117 | 0.01048 | 0.01191 |

### Split: blocked60min

Mean over 3 seed(s); ratio CI = 95% bootstrap over benign test flows (mean of seeds).

| model               |   fpr_out |   fpr_in |   fpr_out_same_hours |   ratio |   ratio_lo |   ratio_hi |     tpr |   n_test_benign_in |   n_test_benign_out |
|:--------------------|----------:|---------:|---------------------:|--------:|-----------:|-----------:|--------:|-------------------:|--------------------:|
| gbdt                |   0.00774 |  0.01242 |              0.0097  | 1.62642 |    1.35949 |    2.00613 | 1       |            33882.3 |               21006 |
| iforest_benign_only |   0.00829 |  0.01139 |              0.00801 | 1.39365 |    1.17155 |    1.68349 | 0.00571 |            33882.3 |               21006 |

Per window (gradient boosting, test flows pooled over seeds, Wilson 95% CI):

|   window | start            | end              | label    |   n_benign_test |     fpr |   ci_lo |   ci_hi |
|---------:|:-----------------|:-----------------|:---------|----------------:|--------:|--------:|--------:|
|        0 | 2015-01-22 11:50 | 2015-01-22 13:50 | fuzzers  |           13217 | 0.01347 | 0.01164 | 0.01558 |
|        1 | 2015-02-18 00:20 | 2015-02-18 12:30 | exploits |           88430 | 0.01234 | 0.01163 | 0.01309 |

## C. Counterfactual retraining

Same training attacks; benign training flows only inside the windows (IN), only outside (OUT), or at random (MIX); equal counts. Shared test set and shared benign validation set (threshold at 1% FPR).

### Split: blocked60min

Mean over 3 seed(s).

| arm   |   n_benign_train |   n_attack_train |   auroc_all |   auroc_vs_in |   auroc_vs_out |   tpr_at_val_thr |   fpr_in |   fpr_out |   n_test_benign_in |   n_test_benign_out |   n_test_attack |   auroc_all_sd |   tpr_at_val_thr_sd |   fpr_in_sd |   fpr_out_sd |
|:------|-----------------:|-----------------:|------------:|--------------:|---------------:|-----------------:|---------:|----------:|-------------------:|--------------------:|----------------:|---------------:|--------------------:|------------:|-------------:|
| IN    |          20683.3 |             3039 |      1      |        1      |              1 |           0.9999 |   0.0119 |    0.0077 |            33882.3 |               21006 |            3354 |              0 |              0.0002 |      0.0014 |       0.0019 |
| MIX   |          20683.3 |             3039 |      1      |        1      |              1 |           0.9999 |   0.0138 |    0.0067 |            33882.3 |               21006 |            3354 |              0 |              0.0002 |      0.0034 |       0.001  |
| OUT   |          20683.3 |             3039 |      0.9999 |        0.9999 |              1 |           0.9999 |   0.0189 |    0.0007 |            33882.3 |               21006 |            3354 |              0 |              0.0002 |      0.0065 |       0.0011 |

### Split: random

Mean over 3 seed(s).

| arm   |   n_benign_train |   n_attack_train |   auroc_all |   auroc_vs_in |   auroc_vs_out |   tpr_at_val_thr |   fpr_in |   fpr_out |   n_test_benign_in |   n_test_benign_out |   n_test_attack |   auroc_all_sd |   tpr_at_val_thr_sd |   fpr_in_sd |   fpr_out_sd |
|:------|-----------------:|-----------------:|------------:|--------------:|---------------:|-----------------:|---------:|----------:|-------------------:|--------------------:|----------------:|---------------:|--------------------:|------------:|-------------:|
| IN    |          18896.3 |          3196.67 |      1      |        1      |              1 |           0.9999 |   0.0105 |    0.0079 |            32420.7 |               23523 |         3196.33 |              0 |              0.0002 |      0.0003 |       0.0015 |
| MIX   |          18896.3 |          3196.67 |      1      |        1      |              1 |           0.9999 |   0.0121 |    0.0068 |            32420.7 |               23523 |         3196.33 |              0 |              0.0002 |      0.0019 |       0.0011 |
| OUT   |          18896.3 |          3196.67 |      0.9999 |        0.9999 |              1 |           0.9998 |   0.0029 |    0.0001 |            32420.7 |               23523 |         3196.33 |              0 |              0.0004 |      0.0041 |       0.0001 |

## Windows

| start            | end              |   min |   n_attack | label    |   labels |   n_benign |
|:-----------------|:-----------------|------:|-----------:|:---------|---------:|-----------:|
| 2015-01-22 11:50 | 2015-01-22 13:50 |   120 |        872 | fuzzers  |        9 |       8836 |
| 2015-02-18 00:20 | 2015-02-18 12:30 |   730 |       5521 | exploits |        9 |      55939 |
