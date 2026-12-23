# Leak audit: CIC-IDS2017 (BCCC, NTLFlowLyzer)

Meter: NTLFlowLyzer. 18 file(s), 2.0 GB, 2,438,052 rows; sample 0.05 (seed 0): **122,088 flows** (32,573 attack), 110 numeric features.
Label column `label` (detected); capture time `timestamp` (date string %Y-%m-%d %H:%M:%S.%f); 0 rows dropped (repeated headers, empty or excluded labels); 1 rows with an unusable timestamp (no date, unparsable or outside 1995-2035) left out of the time-based checks.

Unusable timestamps per file (data quality):

| file | unusable | of |
|---|---|---|
| tuesday_benign.csv | 1 | 19,796 |


## Summary

| Channel | Flag | Key number |
|---|---|---|
| T1 explicit time | present | columns: timestamp; missed by the usual drop list: none |
| T2 sentinel | LEAK | flows with a feature equal to their own capture time: 38.50% (any epoch value: 38.50%) |
| T3 monotone proxy | clean | max abs Spearman rho 0.0855; benign time R^2 0.3832 |
| T4 schedule | risk | benign in-window AUROC 0.8164 (hour-matched 0.8134) |
| T5 split | low | random minus 10-min-blocked TPR@1%FPR 0.0016 |
| Time oracle | time separates | AUROC from capture time alone 0.9866 |

## T1 explicit time columns

| column    | numeric   | spearman_with_time   | caught_by_default_drop   |
|:----------|:----------|:---------------------|:-------------------------|
| timestamp | False     |                      | True                     |

## T2 features holding absolute time

Window: capture period +/- 30 days (2017-06-03 08:06 .. 2017-08-06 15:58).
- Suspect columns (>= 0.1% of values equal the flow's capture time): packets_iat_mean, packet_iat_max, packet_iat_min, packet_iat_total, fwd_packets_iat_mean, fwd_packets_iat_max, fwd_packets_iat_min, fwd_packets_iat_total, bwd_packets_iat_mean, bwd_packets_iat_max, bwd_packets_iat_min, bwd_packets_iat_total
- Flows on the diagonal: benign 35.17%, attack 47.66%

|                       | unit   |   share_in_window |   share_on_diagonal |   clock_offset_h |
|:----------------------|:-------|------------------:|--------------------:|-----------------:|
| fwd_packets_iat_mean  | s      |           0.30973 |             0.30973 |                4 |
| fwd_packets_iat_max   | s      |           0.30973 |             0.30973 |                4 |
| fwd_packets_iat_min   | s      |           0.30973 |             0.30973 |                4 |
| fwd_packets_iat_total | s      |           0.30973 |             0.30973 |                4 |
| bwd_packets_iat_mean  | s      |           0.22589 |             0.2259  |                4 |
| bwd_packets_iat_max   | s      |           0.22589 |             0.2259  |                4 |
| bwd_packets_iat_min   | s      |           0.22589 |             0.2259  |                4 |
| bwd_packets_iat_total | s      |           0.22589 |             0.2259  |                4 |
| packets_iat_mean      | s      |           0.22303 |             0.22303 |                4 |
| packet_iat_max        | s      |           0.22303 |             0.22303 |                4 |
| packet_iat_min        | s      |           0.22303 |             0.22303 |                4 |
| packet_iat_total      | s      |           0.22303 |             0.22303 |                4 |

Leak strength (gradient boosting, random half split):

|                                      |   auroc |   tpr_1pct |
|:-------------------------------------|--------:|-----------:|
| (a) suspect columns only, raw        |  0.9985 |     0.9739 |
| (b) suspect columns only, epoch -> 0 |  0.9685 |     0.7609 |
| (c) all features, raw                |  0.9999 |     0.999  |
| (d) all features, epoch -> 0         |  0.995  |     0.7847 |

## T3 monotone proxies

- Benign capture time from all features: `{'r2_benign_time': 0.3832, 'mae_hours': 18.59, 'span_hours': 104.1, 'n': 89514, 'top_features': {'fwd_packets_iat_min': 0.478, 'bwd_packets_iat_mean': 0.21, 'packets_count': 0.123, 'fwd_packets_iat_max': 0.045, 'fwd_init_win_bytes': 0.032}}`
- ... without the T2 columns: `{'r2_benign_time': 0.0513, 'mae_hours': 28.36, 'span_hours': 104.1, 'n': 89514, 'top_features': {'fwd_init_win_bytes': 0.263, 'fwd_avg_segment_size': 0.134, 'fwd_packets_rate': 0.105, 'std_header_bytes': 0.048, 'bytes_rate': 0.035}}`
- File order vs. capture time (Spearman, weighted over files): 0.9354

Top features by |Spearman rho| with capture time (benign flows):

|                       |     rho |
|:----------------------|--------:|
| fwd_packets_iat_min   |  0.0855 |
| bwd_packets_iat_min   |  0.0849 |
| bwd_packets_iat_mean  |  0.0752 |
| bwd_packets_iat_total |  0.0743 |
| bwd_packets_iat_max   |  0.0739 |
| fwd_packets_iat_mean  |  0.0719 |
| fwd_packets_iat_total |  0.0714 |
| fwd_packets_iat_max   |  0.071  |
| max_header_bytes      | -0.056  |
| min_header_bytes      | -0.0546 |

## T4 capture schedule

| label             |   count | start            | end              |   span_h |   windows_gap30min |
|:------------------|--------:|:-----------------|:-----------------|---------:|-------------------:|
| benign            |   89514 | 2017-07-03 07:56 | 2017-07-07 16:02 |   104.1  |                  5 |
| botnet_ares       |     279 | 2017-07-07 09:04 | 2017-07-07 16:00 |     6.94 |                  1 |
| ddos_loit         |    4792 | 2017-07-07 14:56 | 2017-07-07 15:16 |     0.33 |                  1 |
| dos_goldeneye     |     387 | 2017-07-05 10:10 | 2017-07-05 10:28 |     0.3  |                  1 |
| dos_hulk          |   17489 | 2017-07-05 09:43 | 2017-07-05 10:06 |     0.39 |                  1 |
| dos_slowhttptest  |     359 | 2017-07-05 09:14 | 2017-07-05 09:41 |     0.45 |                  1 |
| dos_slowloris     |     273 | 2017-07-05 08:48 | 2017-07-05 09:13 |     0.42 |                  1 |
| ftp-patator       |     470 | 2017-07-04 08:19 | 2017-07-04 09:19 |     1.01 |                  1 |
| port_scan         |    8028 | 2017-07-07 12:56 | 2017-07-07 14:23 |     1.46 |                  2 |
| ssh-patator       |     289 | 2017-07-04 13:09 | 2017-07-04 14:11 |     1.04 |                  1 |
| web_brute_force   |     140 | 2017-07-06 08:22 | 2017-07-06 08:59 |     0.63 |                  1 |
| web_sql_injection |       2 | 2017-07-06 09:40 | 2017-07-06 09:40 |     0    |                  1 |
| web_xss           |      65 | 2017-07-06 09:15 | 2017-07-06 09:35 |     0.32 |                  1 |

128 attack bins of 5 min; 31.43% of benign flows fall inside them. Classifier, benign inside vs. outside attack windows:

- all benign: auroc 0.8164, tpr_1pct 0.313, n_test 44757
- hour-of-day matched: auroc 0.8134, tpr_1pct 0.3247, n_test 27613

## T5 random vs. time-blocked split (attack vs. benign, gradient boosting)

**Features as released**

| Split | AUROC | TPR@1%FPR | test flows | blocks |
|---|---|---|---|---|
| random | 0.9999 | 0.999 | 61044 |  |
| blocked_1min | 0.9998 | 0.9982 | 67709 | 2138 |
| blocked_10min | 0.9991 | 0.9974 | 50967 | 219 |
| blocked_60min | 0.9983 | 0.9809 | 50417 | 42 |

- gap 1min: {'auroc': 0.0001, 'tpr_1pct': 0.0008}
- gap 10min: {'auroc': 0.0008, 'tpr_1pct': 0.0016}
- gap 60min: {'auroc': 0.0016, 'tpr_1pct': 0.0181}

**Features epoch -> 0**

| Split | AUROC | TPR@1%FPR | test flows | blocks |
|---|---|---|---|---|
| random | 0.9949 | 0.7845 | 61044 |  |
| blocked_1min | 0.9953 | 0.7994 | 67709 | 2138 |
| blocked_10min | 0.9938 | 0.7461 | 50967 | 219 |
| blocked_60min | 0.9877 | 0.6346 | 50417 | 42 |

- gap 1min: {'auroc': -0.0004, 'tpr_1pct': -0.0149}
- gap 10min: {'auroc': 0.0011, 'tpr_1pct': 0.0384}
- gap 60min: {'auroc': 0.0072, 'tpr_1pct': 0.1499}

## Time oracle (label from capture time alone)

- random split: auroc 0.9866, tpr_1pct 0.7351, n_test 61044
- 10-min blocked split: auroc 0.9277, tpr_1pct 0.0, n_test 50967
- hour of day only: auroc 0.9585, tpr_1pct 0.3556, n_test 61044

Per attack label (vs. benign, random split):

|                  |     n |   auroc |   tpr_1pct |
|:-----------------|------:|--------:|-----------:|
| dos_hulk         | 17489 |  0.9977 |     0.9871 |
| port_scan        |  8028 |  0.999  |     0.9943 |
| ddos_loit        |  4792 |  0.9964 |     0.9553 |
| ftp-patator      |   470 |  0.9813 |     0.2383 |
| dos_goldeneye    |   387 |  0.9107 |     0.9124 |
| dos_slowhttptest |   359 |  0.9935 |     0.7389 |
| ssh-patator      |   289 |  0.9836 |     0.1931 |
| botnet_ares      |   279 |  0.9404 |     0.1643 |
| dos_slowloris    |   273 |  0.9918 |     0.4672 |
| web_brute_force  |   140 |  0.9893 |     0.4429 |
| web_xss          |    65 |  0.3642 |     0.3636 |

_Runtime (s): {'T1': 0.1, 'T2': 4.7, 'T3': 4.1, 'T4': 1.7, 'T5': 11.3, 'oracle': 4.1}; sampling 17.9 s._
