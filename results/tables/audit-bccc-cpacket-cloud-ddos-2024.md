# Leak audit: Cloud-DDoS-2024 (BCCC, NTLFlowLyzer)

Meter: NTLFlowLyzer. 1 file(s), 1.2 GB, 700,776 rows; sample 0.05 (seed 0): **31,989 flows** (11,325 attack), 300 numeric features.
Label column `activity` (config); capture time `timestamp` (date string %Y-%m-%d %H:%M:%S.%f); 2,885 rows dropped (repeated headers, empty or excluded labels); 0 rows with an unusable timestamp (no date, unparsable or outside 1995-2035) left out of the time-based checks.

Benign vs. attack from `label`; class names from `activity`.


## Summary

| Channel | Flag | Key number |
|---|---|---|
| T1 explicit time | present | columns: timestamp; missed by the usual drop list: none |
| T2 sentinel | LEAK | flows with a feature equal to their own capture time: 68.97% (any epoch value: 68.97%) |
| T3 monotone proxy | warn | max abs Spearman rho 0.5127; benign time R^2 0.8696 |
| T4 schedule | risk | benign in-window AUROC 0.9882 (hour-matched 0.9912) |
| T5 split | risk | random minus 10-min-blocked TPR@1%FPR 0.0785 |
| Time oracle | time separates | AUROC from capture time alone 0.9728 |

## T1 explicit time columns

| column    | numeric   | spearman_with_time   | caught_by_default_drop   |
|:----------|:----------|:---------------------|:-------------------------|
| timestamp | False     |                      | True                     |

## T2 features holding absolute time

Window: capture period +/- 30 days (2023-11-14 09:05 .. 2024-01-18 16:53).
- Suspect columns (>= 0.1% of values equal the flow's capture time): packets_iat_mean, packet_iat_max, packet_iat_min, packet_iat_total, packets_iat_median, packets_iat_mode, fwd_packets_iat_mean, fwd_packets_iat_max, fwd_packets_iat_min, fwd_packets_iat_total, fwd_packets_iat_median, fwd_packets_iat_mode, bwd_packets_iat_mean, bwd_packets_iat_max, bwd_packets_iat_min, bwd_packets_iat_total, bwd_packets_iat_median, bwd_packets_iat_mode
- Flows on the diagonal: benign 69.93%, attack 67.23%

|                        | unit   |   share_in_window |   share_on_diagonal |   clock_offset_h |
|:-----------------------|:-------|------------------:|--------------------:|-----------------:|
| fwd_packets_iat_mean   | s      |           0.59542 |             0.59542 |                5 |
| fwd_packets_iat_max    | s      |           0.59542 |             0.59542 |                5 |
| fwd_packets_iat_min    | s      |           0.59542 |             0.59542 |                5 |
| fwd_packets_iat_total  | s      |           0.59542 |             0.59542 |                5 |
| fwd_packets_iat_median | s      |           0.59542 |             0.59542 |                5 |
| fwd_packets_iat_mode   | s      |           0.59542 |             0.59542 |                5 |
| packets_iat_mean       | s      |           0.49908 |             0.49908 |                5 |
| packet_iat_max         | s      |           0.49908 |             0.49908 |                5 |
| packet_iat_min         | s      |           0.49908 |             0.49908 |                5 |
| packet_iat_total       | s      |           0.49908 |             0.49908 |                5 |
| packets_iat_median     | s      |           0.49908 |             0.49908 |                5 |
| packets_iat_mode       | s      |           0.49908 |             0.49908 |                5 |
| bwd_packets_iat_mean   | s      |           0.21357 |             0.21357 |                5 |
| bwd_packets_iat_max    | s      |           0.21357 |             0.21357 |                5 |
| bwd_packets_iat_min    | s      |           0.21357 |             0.21357 |                5 |
| bwd_packets_iat_total  | s      |           0.21357 |             0.21357 |                5 |
| bwd_packets_iat_median | s      |           0.21357 |             0.21357 |                5 |
| bwd_packets_iat_mode   | s      |           0.21357 |             0.21357 |                5 |

Leak strength (gradient boosting, random half split):

|                                      |   auroc |   tpr_1pct |
|:-------------------------------------|--------:|-----------:|
| (a) suspect columns only, raw        |  0.9935 |     0.8956 |
| (b) suspect columns only, epoch -> 0 |  0.8381 |     0.3175 |
| (c) all features, raw                |  0.9976 |     0.9541 |
| (d) all features, epoch -> 0         |  0.9868 |     0.8891 |

## T3 monotone proxies

- Benign capture time from all features: `{'r2_benign_time': 0.8696, 'mae_hours': 5.92, 'span_hours': 128.0, 'n': 20664, 'top_features': {'fwd_packets_iat_median': 0.459, 'mode_fwd_packets_delta_len': 0.225, 'packets_iat_mode': 0.081, 'mean_packets_delta_time': 0.075, 'fwd_min_header_bytes': 0.029}}`
- ... without the T2 columns: `{'r2_benign_time': 0.5666, 'mae_hours': 19.38, 'span_hours': 128.0, 'n': 20664, 'top_features': {'syn_flag_percentage_in_total': 0.374, 'fwd_mode_header_bytes': 0.214, 'mean_header_bytes_delta_len': 0.096, 'fwd_min_header_bytes': 0.066, 'duration': 0.041}}`
- File order vs. capture time (Spearman, weighted over files): 0.9993

Top features by |Spearman rho| with capture time (benign flows):

|                             |    rho |
|:----------------------------|-------:|
| fwd_packets_iat_median      | 0.5127 |
| fwd_packets_iat_mean        | 0.5093 |
| fwd_packets_iat_total       | 0.5058 |
| fwd_packets_iat_max         | 0.5056 |
| fwd_packets_iat_mode        | 0.4684 |
| fwd_packets_iat_min         | 0.4642 |
| bwd_payload_bytes_cov       | 0.3846 |
| bwd_skewness_header_bytes   | 0.3804 |
| bwd_payload_bytes_skewness  | 0.3758 |
| skewness_packets_delta_time | 0.3591 |

## T4 capture schedule

| label                      |   count | start            | end              |   span_h |   windows_gap30min |
|:---------------------------|--------:|:-----------------|:-----------------|---------:|-------------------:|
| attack-killall-v2          |     299 | 2023-12-18 10:00 | 2023-12-18 10:29 |     0.49 |                  1 |
| attack-killer-tcp          |     333 | 2023-12-18 11:30 | 2023-12-18 11:59 |     0.5  |                  1 |
| attack-tcp-bypass-v1       |    6806 | 2023-12-18 09:30 | 2023-12-18 09:59 |     0.5  |                  1 |
| attack-tcp-control         |     309 | 2023-12-18 13:00 | 2023-12-18 13:29 |     0.5  |                  1 |
| attack-tcp-flag-ack        |     514 | 2023-12-18 14:30 | 2023-12-18 14:59 |     0.5  |                  1 |
| attack-tcp-flag-ack-psh    |     373 | 2023-12-18 15:30 | 2023-12-18 15:59 |     0.5  |                  1 |
| attack-tcp-flag-mix        |     374 | 2023-12-18 13:30 | 2023-12-18 13:59 |     0.5  |                  1 |
| attack-tcp-flag-osyn       |      45 | 2023-12-19 10:30 | 2023-12-19 10:58 |     0.48 |                  1 |
| attack-tcp-flag-osynp      |      36 | 2023-12-19 11:00 | 2023-12-19 11:29 |     0.49 |                  1 |
| attack-tcp-flag-rst-ack    |      83 | 2023-12-19 09:00 | 2023-12-19 09:29 |     0.5  |                  1 |
| attack-tcp-flag-syn        |     392 | 2023-12-18 14:00 | 2023-12-18 14:29 |     0.5  |                  1 |
| attack-tcp-flag-syn-ack    |     426 | 2023-12-18 15:00 | 2023-12-18 15:29 |     0.5  |                  1 |
| attack-tcp-flag-syn-tfo    |     188 | 2023-12-19 09:30 | 2023-12-19 09:59 |     0.49 |                  1 |
| attack-tcp-flag-syn-time   |      59 | 2023-12-19 10:00 | 2023-12-19 10:29 |     0.49 |                  1 |
| attack-tcp-igmp            |     357 | 2023-12-18 10:30 | 2023-12-18 10:59 |     0.49 |                  1 |
| attack-tcp-syn             |     330 | 2023-12-18 11:00 | 2023-12-18 11:29 |     0.5  |                  1 |
| attack-tcp-valid-syn       |     401 | 2023-12-18 08:56 | 2023-12-18 09:29 |     0.55 |                  1 |
| benign                     |   15024 | 2023-12-14 09:01 | 2023-12-19 16:59 |   127.98 |                  4 |
| benign-email-receive       |      89 | 2023-12-14 09:17 | 2023-12-19 15:57 |   126.67 |                 22 |
| benign-email-send          |      94 | 2023-12-14 09:25 | 2023-12-19 16:55 |   127.5  |                 21 |
| benign-ftp                 |      23 | 2023-12-14 11:41 | 2023-12-19 14:08 |   122.45 |                 11 |
| benign-ssh                 |     133 | 2023-12-14 09:30 | 2023-12-19 15:54 |   126.4  |                 15 |
| benign-systemic            |    2433 | 2023-12-14 09:04 | 2023-12-19 16:59 |   127.91 |                  4 |
| benign-telnet              |     241 | 2023-12-14 09:01 | 2023-12-19 16:53 |   127.88 |                 13 |
| benign-web_browsing_http-s |    2627 | 2023-12-14 09:01 | 2023-12-19 16:49 |   127.8  |                  4 |

105 attack bins of 5 min; 16.77% of benign flows fall inside them. Classifier, benign inside vs. outside attack windows:

- all benign: auroc 0.9882, tpr_1pct 0.7107, n_test 10332
- hour-of-day matched: auroc 0.9912, tpr_1pct 0.7835, n_test 3429

## T5 random vs. time-blocked split (attack vs. benign, gradient boosting)

**Features as released**

| Split | AUROC | TPR@1%FPR | test flows | blocks |
|---|---|---|---|---|
| random | 0.9976 | 0.9541 | 15995 |  |
| blocked_1min | 0.9963 | 0.9424 | 15399 | 1921 |
| blocked_10min | 0.9899 | 0.8756 | 11033 | 195 |
| blocked_60min | 0.9965 | 0.9736 | 16836 | 35 |

- gap 1min: {'auroc': 0.0013, 'tpr_1pct': 0.0117}
- gap 10min: {'auroc': 0.0077, 'tpr_1pct': 0.0785}
- gap 60min: {'auroc': 0.0011, 'tpr_1pct': -0.0195}

**Features epoch -> 0**

| Split | AUROC | TPR@1%FPR | test flows | blocks |
|---|---|---|---|---|
| random | 0.9868 | 0.8891 | 15995 |  |
| blocked_1min | 0.9829 | 0.8744 | 15399 | 1921 |
| blocked_10min | 0.967 | 0.7593 | 11033 | 195 |
| blocked_60min | 0.8712 | 0.1822 | 16836 | 35 |

- gap 1min: {'auroc': 0.0039, 'tpr_1pct': 0.0147}
- gap 10min: {'auroc': 0.0198, 'tpr_1pct': 0.1298}
- gap 60min: {'auroc': 0.1156, 'tpr_1pct': 0.7069}

## Time oracle (label from capture time alone)

- random split: auroc 0.9728, tpr_1pct 0.6055, n_test 15995
- 10-min blocked split: auroc 0.9269, tpr_1pct 0.0, n_test 11033
- hour of day only: auroc 0.8564, tpr_1pct 0.5702, n_test 15995

Per attack label (vs. benign, random split):

|                          |    n |   auroc |   tpr_1pct |
|:-------------------------|-----:|--------:|-----------:|
| attack-tcp-bypass-v1     | 6806 |  0.9995 |     0.9824 |
| attack-tcp-flag-ack      |  514 |  0.9952 |     0.8366 |
| attack-tcp-flag-syn-ack  |  426 |  0.995  |     0.9859 |
| attack-tcp-valid-syn     |  401 |  0.9926 |     0.6517 |
| attack-tcp-flag-syn      |  392 |  0.9941 |     0.8418 |
| attack-tcp-flag-mix      |  374 |  0.9957 |     1      |
| attack-tcp-flag-ack-psh  |  373 |  0.9969 |     0.9626 |
| attack-tcp-igmp          |  357 |  0.9967 |     1      |
| attack-killer-tcp        |  333 |  0.9924 |     0.3952 |
| attack-tcp-syn           |  330 |  0.9956 |     0.8727 |
| attack-tcp-control       |  309 |  0.995  |     0.7032 |
| attack-killall-v2        |  299 |  0.9947 |     0.7667 |
| attack-tcp-flag-syn-tfo  |  188 |  0.9971 |     1      |
| attack-tcp-flag-rst-ack  |   83 |  0.9262 |     0.9286 |
| attack-tcp-flag-syn-time |   59 |  0.9973 |     1      |

_Runtime (s): {'T1': 0.0, 'T2': 3.3, 'T3': 1.6, 'T4': 1.9, 'T5': 8.0, 'oracle': 2.8}; sampling 3.8 s._
