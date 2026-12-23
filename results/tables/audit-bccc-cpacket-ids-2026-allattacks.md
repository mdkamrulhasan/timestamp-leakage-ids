# Leak audit: cPacket-IDS-2026 (BCCC)

Meter: unknown. 18663 file(s), 278.9 GB, 160,943,056 rows; sample 0.05 (seed 0): **8,097,651 flows** (51,039 attack), 320 numeric features.
Label column `label` (detected); capture time `timestamp` (date string %Y-%m-%d %H:%M:%S.%f); 0 rows dropped (repeated headers, empty or excluded labels); 9 rows with an unusable timestamp (no date, unparsable or outside 1995-2035) left out of the time-based checks.

Unusable timestamps per file (data quality):

| file | unusable | of |
|---|---|---|
| from-Monday-Sep-15-2025-13pm/bccc-cpacket-capture-batch-2.pcap3993.csv | 1 | 713 |
| from-Monday-Sep-15-2025-13pm/bccc-cpacket-capture-batch-2.pcap6481.csv | 1 | 6,156 |
| from-Monday-Sep-15-2025-13pm/bccc-cpacket-capture-batch-2.pcap6621.csv | 1 | 5,986 |
| from-Monday-Sep-15-2025-13pm/bccc-cpacket-capture-batch-2.pcap6662.csv | 1 | 5,845 |
| from-Saturday-Sep-27-2025-12pm/bccc-cpacket-capture-batch-4.pcap4989.csv | 1 | 383 |
| from-Saturday-Sep-27-2025-12pm/bccc-cpacket-capture-batch-4.pcap602.csv | 1 | 223 |
| from-Saturday-Sep-27-2025-12pm/bccc-cpacket-capture-batch-4.pcap6437.csv | 1 | 879 |
| from-Saturday-Sep-27-2025-12pm/bccc-cpacket-capture-batch-4.pcap7866.csv | 1 | 1,273 |
| from-Saturday-Sep-27-2025-12pm/bccc-cpacket-capture-batch-4.pcap9220.csv | 1 | 823 |


## Summary

| Channel | Flag | Key number |
|---|---|---|
| T1 explicit time | present | columns: timestamp; missed by the usual drop list: none |
| T2 sentinel | LEAK | flows with a feature equal to their own capture time: 67.91% (any epoch value: 67.91%) |
| T3 monotone proxy | clean | max abs Spearman rho 0.4019; benign time R^2 0.711 |
| T4 schedule | risk | benign in-window AUROC 0.9601 (hour-matched 0.9558) |
| T5 split | low | random minus 10-min-blocked TPR@1%FPR 0.0077 |
| Time oracle | time separates | AUROC from capture time alone 0.9184 |

## T1 explicit time columns

| column    | numeric   | spearman_with_time   | caught_by_default_drop   |
|:----------|:----------|:---------------------|:-------------------------|
| timestamp | False     |                      | True                     |

## T2 features holding absolute time

Window: capture period +/- 30 days (2025-08-16 15:27 .. 2025-11-01 11:31).
- Suspect columns (>= 0.1% of values equal the flow's capture time): packets_iat_mean, packet_iat_max, packet_iat_min, packet_iat_total, packets_iat_median, packets_iat_mode, fwd_packets_iat_mean, fwd_packets_iat_max, fwd_packets_iat_min, fwd_packets_iat_total, fwd_packets_iat_median, fwd_packets_iat_mode, bwd_packets_iat_mean, bwd_packets_iat_max, bwd_packets_iat_min, bwd_packets_iat_total, bwd_packets_iat_median, bwd_packets_iat_mode
- Flows on the diagonal: benign 67.74%, attack 94.66%

|                        | unit   |   share_in_window |   share_on_diagonal |   clock_offset_h |
|:-----------------------|:-------|------------------:|--------------------:|-----------------:|
| fwd_packets_iat_mean   | s      |           0.45414 |             0.45414 |                4 |
| fwd_packets_iat_max    | s      |           0.45414 |             0.45414 |                4 |
| fwd_packets_iat_min    | s      |           0.45414 |             0.45414 |                4 |
| fwd_packets_iat_total  | s      |           0.45414 |             0.45414 |                4 |
| fwd_packets_iat_median | s      |           0.45414 |             0.45414 |                4 |
| fwd_packets_iat_mode   | s      |           0.45414 |             0.45414 |                4 |
| packets_iat_mean       | s      |           0.42781 |             0.42781 |                4 |
| packet_iat_max         | s      |           0.42781 |             0.42781 |                4 |
| packet_iat_min         | s      |           0.42781 |             0.42781 |                4 |
| packet_iat_total       | s      |           0.42781 |             0.42781 |                4 |
| packets_iat_median     | s      |           0.42781 |             0.42781 |                4 |
| packets_iat_mode       | s      |           0.42781 |             0.42781 |                4 |
| bwd_packets_iat_mean   | s      |           0.29144 |             0.29144 |                4 |
| bwd_packets_iat_max    | s      |           0.29144 |             0.29144 |                4 |
| bwd_packets_iat_min    | s      |           0.29144 |             0.29144 |                4 |
| bwd_packets_iat_total  | s      |           0.29144 |             0.29144 |                4 |
| bwd_packets_iat_median | s      |           0.29144 |             0.29144 |                4 |
| bwd_packets_iat_mode   | s      |           0.29144 |             0.29144 |                4 |

Leak strength (gradient boosting, random half split):

|                                      |   auroc |   tpr_1pct |
|:-------------------------------------|--------:|-----------:|
| (a) suspect columns only, raw        |  0.9736 |     0.4503 |
| (b) suspect columns only, epoch -> 0 |  0.769  |     0.037  |
| (c) all features, raw                |  0.999  |     0.9888 |
| (d) all features, epoch -> 0         |  0.995  |     0.9752 |

## T3 monotone proxies

- Benign capture time from all features: `{'r2_benign_time': 0.711, 'mae_hours': 29.43, 'span_hours': 405.5, 'n': 100000, 'top_features': {'fwd_packets_iat_mean': 0.434, 'fwd_packets_iat_total': 0.212, 'rst_flag_percentage_in_total': 0.081, 'bwd_packets_iat_min': 0.077, 'median_packets_delta_time': 0.033}}`
- ... without the T2 columns: `{'r2_benign_time': 0.3925, 'mae_hours': 60.55, 'span_hours': 405.5, 'n': 100000, 'top_features': {'syn_flag_percentage_in_total': 0.252, 'ack_flag_percentage_in_total': 0.156, 'rst_flag_percentage_in_total': 0.109, 'bwd_rst_flag_percentage_in_bwd_packets': 0.09, 'packets_iat_cov': 0.046}}`
- File order vs. capture time (Spearman, weighted over files): 0.6475

Top features by |Spearman rho| with capture time (benign flows):

|                        |    rho |
|:-----------------------|-------:|
| packet_iat_total       | 0.4019 |
| packet_iat_max         | 0.3999 |
| packets_iat_mean       | 0.3915 |
| fwd_packets_iat_total  | 0.3723 |
| fwd_packets_iat_max    | 0.3654 |
| fwd_packets_iat_mean   | 0.358  |
| packets_iat_median     | 0.3497 |
| packets_iat_mode       | 0.3368 |
| fwd_packets_iat_median | 0.335  |
| fwd_packets_iat_mode   | 0.3083 |

## T4 capture schedule

| label                                   |   count | start            | end              |   span_h |   windows_gap30min |
|:----------------------------------------|--------:|:-----------------|:-----------------|---------:|-------------------:|
| apache - mhddos                         |    4401 | 2025-09-29 03:31 | 2025-09-29 06:28 |     2.96 |                  1 |
| benign                                  | 8046603 | 2025-09-15 14:36 | 2025-10-02 12:05 |   405.49 |                  2 |
| bot - mhddos                            |    2261 | 2025-09-28 04:10 | 2025-09-28 07:09 |     3    |                  1 |
| cfb - mhddos                            |      41 | 2025-09-29 16:52 | 2025-09-29 19:42 |     2.83 |                  2 |
| cfbuam - mhddos                         |    3112 | 2025-09-29 20:18 | 2025-09-29 23:09 |     2.85 |                  1 |
| cookie - mhddos                         |    2353 | 2025-09-28 20:57 | 2025-09-28 23:49 |     2.88 |                  1 |
| dgb - mhddos                            |     358 | 2025-09-29 13:35 | 2025-09-29 16:26 |     2.85 |                  1 |
| downloader - mhddos                     |     402 | 2025-09-28 14:23 | 2025-09-28 17:09 |     2.77 |                  1 |
| even - mhddos                           |    4125 | 2025-09-29 00:11 | 2025-09-29 03:08 |     2.96 |                  1 |
| fragmented / malformed packets hping3   |    3555 | 2025-09-23 04:40 | 2025-09-23 09:37 |     4.96 |                  1 |
| get flood - mhddos                      |     347 | 2025-09-27 18:35 | 2025-09-27 21:29 |     2.9  |                  1 |
| get flood - wrk                         |      60 | 2025-09-23 14:45 | 2025-09-23 15:04 |     0.32 |                  1 |
| head - mhddos                           |     344 | 2025-09-28 17:32 | 2025-09-28 20:29 |     2.96 |                  2 |
| killer - mhddos                         |    3012 | 2025-09-29 06:50 | 2025-09-29 09:48 |     2.96 |                  1 |
| post flood - mhddos                     |    2231 | 2025-09-28 00:50 | 2025-09-28 03:48 |     2.97 |                  1 |
| rhex - mhddos                           |    1759 | 2025-09-28 07:32 | 2025-09-28 10:29 |     2.95 |                  1 |
| slowloris (slow headers) - slowhttptest |    4709 | 2025-09-30 01:01 | 2025-09-30 04:19 |     3.31 |                  1 |
| slowloris-type-2                        |    3976 | 2025-09-30 04:40 | 2025-09-30 07:39 |     2.99 |                  1 |
| slowloris-type-3                        |    4299 | 2025-09-30 08:00 | 2025-09-30 10:59 |     2.98 |                  1 |
| slowloris-type-4                        |     918 | 2025-09-30 11:26 | 2025-09-30 13:10 |     1.73 |                  1 |
| spoofed-source syn - hping3             |    1870 | 2025-09-23 10:01 | 2025-09-23 14:24 |     4.39 |                  2 |
| stress - mhddos                         |     768 | 2025-09-28 10:51 | 2025-09-28 13:42 |     2.87 |                  1 |
| syn flood - hping3                      |    4922 | 2025-09-22 23:48 | 2025-09-23 04:16 |     4.47 |                  1 |
| tor - mhddos                            |    1216 | 2025-09-29 10:10 | 2025-09-29 13:08 |     2.97 |                  1 |

615 attack bins of 5 min; 42.52% of benign flows fall inside them. Classifier, benign inside vs. outside attack windows:

- all benign: auroc 0.9601, tpr_1pct 0.6557, n_test 200000
- hour-of-day matched: auroc 0.9558, tpr_1pct 0.5881, n_test 200000

## T5 random vs. time-blocked split (attack vs. benign, gradient boosting)

**Features as released**

| Split | AUROC | TPR@1%FPR | test flows | blocks |
|---|---|---|---|---|
| random | 0.999 | 0.9881 | 200000 |  |
| blocked_1min | 0.9987 | 0.9893 | 199048 | 17887 |
| blocked_10min | 0.9965 | 0.9804 | 182159 | 1876 |
| blocked_60min | 0.9948 | 0.9816 | 156265 | 314 |

- gap 1min: {'auroc': 0.0003, 'tpr_1pct': -0.0012}
- gap 10min: {'auroc': 0.0025, 'tpr_1pct': 0.0077}
- gap 60min: {'auroc': 0.0042, 'tpr_1pct': 0.0065}

**Features epoch -> 0**

| Split | AUROC | TPR@1%FPR | test flows | blocks |
|---|---|---|---|---|
| random | 0.995 | 0.9755 | 200000 |  |
| blocked_1min | 0.995 | 0.9766 | 199048 | 17887 |
| blocked_10min | 0.9928 | 0.9674 | 182159 | 1876 |
| blocked_60min | 0.9924 | 0.9674 | 156265 | 314 |

- gap 1min: {'auroc': 0.0, 'tpr_1pct': -0.0011}
- gap 10min: {'auroc': 0.0022, 'tpr_1pct': 0.0081}
- gap 60min: {'auroc': 0.0026, 'tpr_1pct': 0.0081}

## Time oracle (label from capture time alone)

- random split: auroc 0.9184, tpr_1pct 0.1629, n_test 200000
- 10-min blocked split: auroc 0.8872, tpr_1pct 0.0226, n_test 182159
- hour of day only: auroc 0.7621, tpr_1pct 0.0404, n_test 200000

Per attack label (vs. benign, random split):

|                                         |    n |   auroc |   tpr_1pct |
|:----------------------------------------|-----:|--------:|-----------:|
| syn flood - hping3                      | 4922 |  0.9789 |     0.4799 |
| slowloris (slow headers) - slowhttptest | 4709 |  0.9952 |     0.8458 |
| apache - mhddos                         | 4401 |  0.9565 |     0.2686 |
| slowloris-type-3                        | 4299 |  0.998  |     1      |
| even - mhddos                           | 4125 |  0.997  |     0.9719 |
| slowloris-type-2                        | 3976 |  0.9972 |     1      |
| fragmented / malformed packets hping3   | 3555 |  0.9959 |     0.9584 |
| cfbuam - mhddos                         | 3112 |  0.9987 |     1      |
| killer - mhddos                         | 3012 |  0.9956 |     0.8851 |
| cookie - mhddos                         | 2353 |  0.9982 |     1      |
| bot - mhddos                            | 2261 |  0.9959 |     0.8938 |
| post flood - mhddos                     | 2231 |  0.9939 |     0.791  |
| spoofed-source syn - hping3             | 1870 |  0.9963 |     0.9786 |
| rhex - mhddos                           | 1759 |  0.9948 |     0.8385 |
| tor - mhddos                            | 1216 |  0.9981 |     0.9885 |
| slowloris-type-4                        |  918 |  0.9992 |     1      |
| stress - mhddos                         |  768 |  0.9968 |     1      |
| downloader - mhddos                     |  402 |  0.9908 |     0.8109 |
| dgb - mhddos                            |  358 |  0.9962 |     1      |
| get flood - mhddos                      |  347 |  0.9915 |     0.9017 |
| head - mhddos                           |  344 |  0.6282 |     0.5872 |
| get flood - wrk                         |   60 |  0.0146 |     0      |

_Runtime (s): {'T1': 8.6, 'T2': 95.7, 'T3': 29.7, 'T4': 33.1, 'T5': 107.5, 'oracle': 30.5}; sampling 1753.7 s._
