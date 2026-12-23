# Leak audit: CSE-CIC-IDS2018 (original, CICFlowMeter)

Meter: CICFlowMeter-V3. 10 file(s), 6.9 GB, 16,233,002 rows; sample 0.05 (seed 0): **809,910 flows** (137,086 attack), 69 numeric features.
Label column `label` (detected); capture time `timestamp` (date string %d/%m/%Y %H:%M:%S); 0 rows dropped (repeated headers, empty or excluded labels); 1 timestamps outside 1995-2035 ignored.


## Summary

| Channel | Flag | Key number |
|---|---|---|
| T1 explicit time | present | columns: timestamp; missed by the usual drop list: none |
| T2 sentinel | clean | flows with a feature equal to their own capture time: 0.00% (any epoch value: 0.00%) |
| T3 monotone proxy | clean | max abs Spearman rho 0.0918; benign time R^2 0.1531 |
| T4 schedule | low | benign in-window AUROC 0.6665 (hour-matched 0.6822) |
| T5 split | low | random minus 10-min-blocked TPR@1%FPR 0.0171 |
| Time oracle | time separates | AUROC from capture time alone 0.9283 |

## T1 explicit time columns

| column    | numeric   | spearman_with_time   | caught_by_default_drop   |
|:----------|:----------|:---------------------|:-------------------------|
| timestamp | False     |                      | True                     |

## T2 features holding absolute time

Window: capture period +/- 30 days (2018-01-15 01:14 .. 2018-04-01 12:51).
- Suspect columns (>= 0.1% of values equal the flow's capture time): none
- Flows on the diagonal: benign 0.00%, attack 0.00%

_no feature takes epoch-like values_

## T3 monotone proxies

- Benign capture time from all features: `{'r2_benign_time': 0.1531, 'mae_hours': 53.39, 'span_hours': 396.0, 'n': 100000, 'top_features': {'fwd_seg_size_min': 0.353, 'bwd_iat_min': 0.06, 'subflow_bwd_byts': 0.055, 'fwd_pkt_len_mean': 0.047, 'idle_min': 0.044}}`
- File order vs. capture time (Spearman, weighted over files): 0.0457

Top features by |Spearman rho| with capture time (benign flows):

|                   |     rho |
|:------------------|--------:|
| ece_flag_cnt      |  0.0918 |
| rst_flag_cnt      |  0.0918 |
| init_fwd_win_byts |  0.0862 |
| psh_flag_cnt      |  0.0739 |
| ack_flag_cnt      | -0.0708 |
| fwd_iat_std       | -0.053  |
| flow_iat_std      | -0.05   |
| fwd_seg_size_min  | -0.0436 |
| bwd_iat_std       | -0.0424 |
| fwd_pkt_len_mean  | -0.0393 |

## T4 capture schedule

| label                    |   count | start            | end              |   span_h |   windows_gap30min |
|:-------------------------|--------:|:-----------------|:-----------------|---------:|-------------------:|
| benign                   |  672823 | 2018-02-14 01:00 | 2018-03-02 12:59 |   396    |                 21 |
| bot                      |   14357 | 2018-03-02 01:00 | 2018-03-02 12:59 |    12    |                  2 |
| brute force -web         |      29 | 2018-02-22 10:13 | 2018-02-23 10:49 |    24.59 |                  2 |
| brute force -xss         |       6 | 2018-02-22 02:15 | 2018-02-23 02:08 |    23.88 |                  3 |
| ddos attack-hoic         |   34091 | 2018-02-21 02:11 | 2018-02-21 02:33 |     0.37 |                  1 |
| ddos attack-loic-udp     |      90 | 2018-02-21 10:09 | 2018-02-21 10:43 |     0.57 |                  1 |
| ddos attacks-loic-http   |   28523 | 2018-02-20 01:14 | 2018-02-20 11:16 |    10.04 |                  2 |
| dos attacks-goldeneye    |    2174 | 2018-02-15 09:27 | 2018-02-15 09:57 |     0.49 |                  1 |
| dos attacks-hulk         |   23217 | 2018-02-16 01:45 | 2018-02-16 01:48 |     0.05 |                  1 |
| dos attacks-slowhttptest |    7103 | 2018-02-16 10:12 | 2018-02-16 10:58 |     0.76 |                  1 |
| dos attacks-slowloris    |     580 | 2018-02-15 11:00 | 2018-02-15 11:41 |     0.7  |                  1 |
| ftp-bruteforce           |    9579 | 2018-02-14 10:33 | 2018-02-14 12:10 |     1.62 |                  1 |
| infilteration            |    8022 | 2018-02-28 01:42 | 2018-03-01 10:54 |    33.22 |                  4 |
| sql injection            |       5 | 2018-02-22 04:17 | 2018-02-23 03:17 |    23    |                  3 |
| ssh-bruteforce           |    9310 | 2018-02-14 02:01 | 2018-02-14 03:32 |     1.52 |                  1 |

235 attack bins of 5 min; 24.68% of benign flows fall inside them. Classifier, benign inside vs. outside attack windows:

- all benign: auroc 0.6665, tpr_1pct 0.2872, n_test 200000
- hour-of-day matched: auroc 0.6822, tpr_1pct 0.3269, n_test 147925

## T5 random vs. time-blocked split (attack vs. benign, gradient boosting)

**Features as released**

| Split | AUROC | TPR@1%FPR | test flows | blocks |
|---|---|---|---|---|
| random | 0.9897 | 0.9589 | 200000 |  |
| blocked_1min | 0.9886 | 0.9571 | 206816 | 4643 |
| blocked_10min | 0.9836 | 0.9418 | 159466 | 490 |
| blocked_60min | 0.7726 | 0.0927 | 197379 | 89 |

- gap 1min: {'auroc': 0.0011, 'tpr_1pct': 0.0018}
- gap 10min: {'auroc': 0.0061, 'tpr_1pct': 0.0171}
- gap 60min: {'auroc': 0.2171, 'tpr_1pct': 0.8662}

## Time oracle (label from capture time alone)

- random split: auroc 0.9283, tpr_1pct 0.2606, n_test 200000
- 10-min blocked split: auroc 0.9082, tpr_1pct 0.1678, n_test 159466
- hour of day only: auroc 0.8455, tpr_1pct 0.1115, n_test 200000

Per attack label (vs. benign, random split):

|                          |     n |   auroc |   tpr_1pct |
|:-------------------------|------:|--------:|-----------:|
| ddos attack-hoic         | 34091 |  0.9924 |     0.6359 |
| ddos attacks-loic-http   | 28523 |  0.9673 |     0.1533 |
| dos attacks-hulk         | 23217 |  0.9836 |     0.3091 |
| bot                      | 14357 |  0.9872 |     0.5141 |
| ftp-bruteforce           |  9579 |  0.9935 |     0.7374 |
| ssh-bruteforce           |  9310 |  0.9974 |     1      |
| infilteration            |  8022 |  0.9951 |     0.8439 |
| dos attacks-slowhttptest |  7103 |  0.9999 |     1      |
| dos attacks-goldeneye    |  2174 |  0.998  |     1      |
| dos attacks-slowloris    |   580 |  0.9961 |     1      |
| ddos attack-loic-udp     |    90 |  0.036  |     0      |

_Runtime (s): {'T1': 0.8, 'T2': 0.3, 'T3': 3.3, 'T4': 4.0, 'T5': 11.3, 'oracle': 13.8}; sampling 94.3 s._
