# Leak audit: Aposemat IoT-Bot-2024 (BCCC)

Meter: NTLFlowLyzer. 3 file(s), 151.9 GB, 106,007,497 rows; sample 0.05 (seed 0): **5,299,836 flows** (4,073,657 attack), 286 numeric features.
Label column `sample_classification` (config); capture time `timestamp` (date string %Y-%m-%d %H:%M:%S.%f; 290 values without a date); 0 rows dropped (repeated headers, empty or excluded labels); 295 rows with an unusable timestamp (no date, unparsable or outside 1995-2035) left out of the time-based checks.

Benign vs. attack from `binary_classification`; class names from `sample_classification`.

Unusable timestamps per file (data quality):

| file | unusable | of |
|---|---|---|
| Benign_IoT23.csv | 37 | 1,226,179 |
| Bots_Gagfyt.csv | 1 | 179,317 |
| Mirai_merged.csv | 257 | 3,894,340 |


## Summary

| Channel | Flag | Key number |
|---|---|---|
| T1 explicit time | present | columns: timestamp; missed by the usual drop list: none |
| T2 sentinel | LEAK | flows with a feature equal to their own capture time: 74.54% (any epoch value: 74.54%) |
| T3 monotone proxy | LEAK | max abs Spearman rho 0.9926; benign time R^2 0.9642 |
| T4 schedule | risk | benign in-window AUROC 0.9992 (hour-matched 0.9687) |
| T5 split | low | random minus 10-min-blocked TPR@1%FPR 0.0 |
| Time oracle | weak | AUROC from capture time alone 0.7559 |

## T1 explicit time columns

| column    | numeric   | spearman_with_time   | caught_by_default_drop   |
|:----------|:----------|:---------------------|:-------------------------|
| timestamp | False     |                      | True                     |

## T2 features holding absolute time

Window: capture period +/- 30 days (2018-11-20 17:00 .. 2019-10-20 18:28).
- Suspect columns (>= 0.1% of values equal the flow's capture time): packets_iat_mean, packet_iat_max, packet_iat_min, packet_iat_total, packets_iat_median, packets_iat_mode, fwd_packets_iat_mean, fwd_packets_iat_max, fwd_packets_iat_min, fwd_packets_iat_total, fwd_packets_iat_median, fwd_packets_iat_mode
- Flows on the diagonal: benign 89.52%, attack 70.03%

|                        | unit   |   share_in_window |   share_on_diagonal |   clock_offset_h | clock_offset_h_by_file                                                     |
|:-----------------------|:-------|------------------:|--------------------:|-----------------:|:---------------------------------------------------------------------------|
| fwd_packets_iat_mean   | s      |           0.74529 |             0.74533 |                5 | {'Benign_IoT23.csv': 5.0, 'Bots_Gagfyt.csv': 4.0, 'Mirai_merged.csv': 5.0} |
| fwd_packets_iat_max    | s      |           0.74529 |             0.74533 |                5 | {'Benign_IoT23.csv': 5.0, 'Bots_Gagfyt.csv': 4.0, 'Mirai_merged.csv': 5.0} |
| fwd_packets_iat_min    | s      |           0.74529 |             0.74533 |                5 | {'Benign_IoT23.csv': 5.0, 'Bots_Gagfyt.csv': 4.0, 'Mirai_merged.csv': 5.0} |
| fwd_packets_iat_total  | s      |           0.74529 |             0.74533 |                5 | {'Benign_IoT23.csv': 5.0, 'Bots_Gagfyt.csv': 4.0, 'Mirai_merged.csv': 5.0} |
| fwd_packets_iat_median | s      |           0.74529 |             0.74533 |                5 | {'Benign_IoT23.csv': 5.0, 'Bots_Gagfyt.csv': 4.0, 'Mirai_merged.csv': 5.0} |
| fwd_packets_iat_mode   | s      |           0.74529 |             0.74533 |                5 | {'Benign_IoT23.csv': 5.0, 'Bots_Gagfyt.csv': 4.0, 'Mirai_merged.csv': 5.0} |
| packets_iat_mean       | s      |           0.7452  |             0.74523 |                5 | {'Benign_IoT23.csv': 5.0, 'Bots_Gagfyt.csv': 4.0, 'Mirai_merged.csv': 5.0} |
| packet_iat_max         | s      |           0.7452  |             0.74523 |                5 | {'Benign_IoT23.csv': 5.0, 'Bots_Gagfyt.csv': 4.0, 'Mirai_merged.csv': 5.0} |
| packet_iat_min         | s      |           0.7452  |             0.74523 |                5 | {'Benign_IoT23.csv': 5.0, 'Bots_Gagfyt.csv': 4.0, 'Mirai_merged.csv': 5.0} |
| packet_iat_total       | s      |           0.7452  |             0.74523 |                5 | {'Benign_IoT23.csv': 5.0, 'Bots_Gagfyt.csv': 4.0, 'Mirai_merged.csv': 5.0} |
| packets_iat_median     | s      |           0.7452  |             0.74523 |                5 | {'Benign_IoT23.csv': 5.0, 'Bots_Gagfyt.csv': 4.0, 'Mirai_merged.csv': 5.0} |
| packets_iat_mode       | s      |           0.7452  |             0.74523 |                5 | {'Benign_IoT23.csv': 5.0, 'Bots_Gagfyt.csv': 4.0, 'Mirai_merged.csv': 5.0} |
| bwd_packets_iat_mean   | s      |           0.00019 |             0.00019 |                5 | nan                                                                        |
| bwd_packets_iat_max    | s      |           0.00019 |             0.00019 |                5 | nan                                                                        |
| bwd_packets_iat_min    | s      |           0.00019 |             0.00019 |                5 | nan                                                                        |
| bwd_packets_iat_total  | s      |           0.00019 |             0.00019 |                5 | nan                                                                        |
| bwd_packets_iat_median | s      |           0.00019 |             0.00019 |                5 | nan                                                                        |
| bwd_packets_iat_mode   | s      |           0.00019 |             0.00019 |                5 | nan                                                                        |

Leak strength (gradient boosting, random half split):

|                                      |   auroc |   tpr_1pct |
|:-------------------------------------|--------:|-----------:|
| (a) suspect columns only, raw        |  0.7565 |     0.4259 |
| (b) suspect columns only, epoch -> 0 |  0.685  |     0.296  |
| (c) all features, raw                |  1      |     0.9999 |
| (d) all features, epoch -> 0         |  1      |     0.9999 |

## T3 monotone proxies

- Benign capture time from all features: `{'r2_benign_time': 0.9642, 'mae_hours': 1.37, 'span_hours': 5526.4, 'n': 100000, 'top_features': {'fwd_packets_iat_median': 0.996, 'rst_flag_percentage_in_total': 0.003, 'fwd_init_win_bytes': 0.0, 'fwd_packets_iat_mean': 0.0, 'std_packets_delta_time': 0.0}}`
- ... without the T2 columns: `{'r2_benign_time': 0.9607, 'mae_hours': 2.1, 'span_hours': 5526.4, 'n': 100000, 'top_features': {'total_header_bytes': 0.589, 'fwd_init_win_bytes': 0.406, 'cov_packets_delta_time': 0.003, 'bwd_packets_iat_min': 0.002, 'variance_packets_delta_time': 0.0}}`
- File order vs. capture time (Spearman, weighted over files): 0.1078

Top features by |Spearman rho| with capture time (benign flows):

|                        |    rho |
|:-----------------------|-------:|
| packet_iat_total       | 0.9926 |
| packet_iat_min         | 0.9926 |
| packets_iat_mode       | 0.9926 |
| packets_iat_median     | 0.9926 |
| packets_iat_mean       | 0.9926 |
| packet_iat_max         | 0.9926 |
| fwd_packets_iat_total  | 0.9926 |
| fwd_packets_iat_min    | 0.9926 |
| fwd_packets_iat_mode   | 0.9926 |
| fwd_packets_iat_median | 0.9926 |

## T4 capture schedule

| label   |   count | start            | end              |   span_h |   windows_gap30min |
|:--------|--------:|:-----------------|:-----------------|---------:|-------------------:|
| -       | 1226142 | 2018-07-21 05:33 | 2019-03-08 20:25 |  5534.87 |                 22 |
| gagfyt  |  179316 | 2019-09-19 20:46 | 2019-09-20 18:28 |    21.7  |                  2 |
| mirai   | 3894083 | 2018-12-21 23:07 | 2019-03-09 07:24 |  1856.27 |                  6 |

409 attack bins of 5 min; 84.19% of benign flows fall inside them. Classifier, benign inside vs. outside attack windows:

- all benign: auroc 0.9992, tpr_1pct 0.9971, n_test 200000
- hour-of-day matched: auroc 0.9687, tpr_1pct 0.8856, n_test 26166

## T5 random vs. time-blocked split (attack vs. benign, gradient boosting)

**Features as released**

| Split | AUROC | TPR@1%FPR | test flows | blocks |
|---|---|---|---|---|
| random | 1.0 | 1.0 | 200000 |  |
| blocked_1min | 1.0 | 1.0 | 205339 | 3812 |
| blocked_10min | 1.0 | 1.0 | 185824 | 455 |
| blocked_60min | 0.6177 | 0.2744 | 341792 | 92 |

- gap 1min: {'auroc': 0.0, 'tpr_1pct': 0.0}
- gap 10min: {'auroc': 0.0, 'tpr_1pct': 0.0}
- gap 60min: {'auroc': 0.3823, 'tpr_1pct': 0.7256}

**Features epoch -> 0**

| Split | AUROC | TPR@1%FPR | test flows | blocks |
|---|---|---|---|---|
| random | 1.0 | 1.0 | 200000 |  |
| blocked_1min | 1.0 | 1.0 | 205339 | 3812 |
| blocked_10min | 1.0 | 1.0 | 185824 | 455 |
| blocked_60min | 0.5638 | 0.1525 | 341792 | 92 |

- gap 1min: {'auroc': 0.0, 'tpr_1pct': 0.0}
- gap 10min: {'auroc': 0.0, 'tpr_1pct': 0.0}
- gap 60min: {'auroc': 0.4362, 'tpr_1pct': 0.8475}

## Time oracle (label from capture time alone)

- random split: auroc 0.7559, tpr_1pct 0.4285, n_test 200000
- 10-min blocked split: auroc 0.6519, tpr_1pct 0.2198, n_test 185824
- hour of day only: auroc 0.6705, tpr_1pct 0.1648, n_test 200000

Per attack label (vs. benign, random split):

|        |                n |   auroc |   tpr_1pct |
|:-------|-----------------:|--------:|-----------:|
| mirai  |      3.89408e+06 |  0.7332 |     0.4018 |
| gagfyt | 179316           |  1      |     1      |

_Runtime (s): {'T1': 5.1, 'T2': 43.0, 'T3': 6.3, 'T4': 7.8, 'T5': 64.4, 'oracle': 4.3}; sampling 809.4 s._
