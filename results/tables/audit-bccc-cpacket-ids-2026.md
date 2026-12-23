# Leak audit: cPacket-IDS-2026 (BCCC)

Meter: unknown. 18663 file(s), 278.9 GB, 160,943,056 rows; sample 0.05 (seed 0): **8,049,145 flows** (2,533 attack), 320 numeric features.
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
| T2 sentinel | LEAK | flows with a feature equal to their own capture time: 67.75% (any epoch value: 67.75%) |
| T3 monotone proxy | clean | max abs Spearman rho 0.4019; benign time R^2 0.711 |
| T4 schedule | risk | benign in-window AUROC 0.9558 (hour-matched 0.9485) |
| T5 split | risk | random minus 10-min-blocked TPR@1%FPR 0.3757 |
| Time oracle | time separates | AUROC from capture time alone 0.9136 |

## T1 explicit time columns

| column    | numeric   | spearman_with_time   | caught_by_default_drop   |
|:----------|:----------|:---------------------|:-------------------------|
| timestamp | False     |                      | True                     |

## T2 features holding absolute time

Window: capture period +/- 30 days (2025-08-16 15:18 .. 2025-11-01 11:31).
- Suspect columns (>= 0.1% of values equal the flow's capture time): packets_iat_mean, packet_iat_max, packet_iat_min, packet_iat_total, packets_iat_median, packets_iat_mode, fwd_packets_iat_mean, fwd_packets_iat_max, fwd_packets_iat_min, fwd_packets_iat_total, fwd_packets_iat_median, fwd_packets_iat_mode, bwd_packets_iat_mean, bwd_packets_iat_max, bwd_packets_iat_min, bwd_packets_iat_total, bwd_packets_iat_median, bwd_packets_iat_mode
- Flows on the diagonal: benign 67.74%, attack 94.67%

|                        | unit   |   share_in_window |   share_on_diagonal |   clock_offset_h |
|:-----------------------|:-------|------------------:|--------------------:|-----------------:|
| fwd_packets_iat_mean   | s      |           0.45128 |             0.45128 |                4 |
| fwd_packets_iat_max    | s      |           0.45128 |             0.45128 |                4 |
| fwd_packets_iat_min    | s      |           0.45128 |             0.45128 |                4 |
| fwd_packets_iat_total  | s      |           0.45128 |             0.45128 |                4 |
| fwd_packets_iat_median | s      |           0.45128 |             0.45128 |                4 |
| fwd_packets_iat_mode   | s      |           0.45128 |             0.45128 |                4 |
| packets_iat_mean       | s      |           0.42493 |             0.42493 |                4 |
| packet_iat_max         | s      |           0.42493 |             0.42493 |                4 |
| packet_iat_min         | s      |           0.42493 |             0.42493 |                4 |
| packet_iat_total       | s      |           0.42493 |             0.42493 |                4 |
| packets_iat_median     | s      |           0.42493 |             0.42493 |                4 |
| packets_iat_mode       | s      |           0.42493 |             0.42493 |                4 |
| bwd_packets_iat_mean   | s      |           0.29293 |             0.29293 |                4 |
| bwd_packets_iat_max    | s      |           0.29293 |             0.29293 |                4 |
| bwd_packets_iat_min    | s      |           0.29293 |             0.29293 |                4 |
| bwd_packets_iat_total  | s      |           0.29293 |             0.29293 |                4 |
| bwd_packets_iat_median | s      |           0.29293 |             0.29293 |                4 |
| bwd_packets_iat_mode   | s      |           0.29293 |             0.29293 |                4 |

Leak strength (gradient boosting, random half split):

|                                      |   auroc |   tpr_1pct |
|:-------------------------------------|--------:|-----------:|
| (a) suspect columns only, raw        |  0.9621 |     0.4052 |
| (b) suspect columns only, epoch -> 0 |  0.7606 |     0.0284 |
| (c) all features, raw                |  0.5128 |     0.4763 |
| (d) all features, epoch -> 0         |  0.9894 |     0.9487 |

## T3 monotone proxies

- Benign capture time from all features: `{'r2_benign_time': 0.711, 'mae_hours': 29.43, 'span_hours': 405.5, 'n': 100000, 'top_features': {'fwd_packets_iat_mean': 0.434, 'fwd_packets_iat_total': 0.212, 'rst_flag_percentage_in_total': 0.081, 'bwd_packets_iat_min': 0.077, 'median_packets_delta_time': 0.033}}`
- ... without the T2 columns: `{'r2_benign_time': 0.3925, 'mae_hours': 60.55, 'span_hours': 405.5, 'n': 100000, 'top_features': {'syn_flag_percentage_in_total': 0.252, 'ack_flag_percentage_in_total': 0.156, 'rst_flag_percentage_in_total': 0.109, 'bwd_rst_flag_percentage_in_bwd_packets': 0.09, 'packets_iat_cov': 0.046}}`
- File order vs. capture time (Spearman, weighted over files): 0.6485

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
| apache - mhddos                         |     242 | 2025-09-29 03:31 | 2025-09-29 06:28 |     2.95 |                  1 |
| benign                                  | 8046603 | 2025-09-15 14:36 | 2025-10-02 12:05 |   405.49 |                  2 |
| bot - mhddos                            |      88 | 2025-09-28 04:16 | 2025-09-28 07:09 |     2.89 |                  1 |
| cfb - mhddos                            |       4 | 2025-09-29 17:57 | 2025-09-29 19:03 |     1.1  |                  2 |
| cfbuam - mhddos                         |     141 | 2025-09-29 20:21 | 2025-09-29 23:09 |     2.8  |                  2 |
| cookie - mhddos                         |     124 | 2025-09-28 21:30 | 2025-09-28 23:46 |     2.27 |                  1 |
| dgb - mhddos                            |      15 | 2025-09-29 13:36 | 2025-09-29 15:43 |     2.11 |                  3 |
| downloader - mhddos                     |      22 | 2025-09-28 14:25 | 2025-09-28 16:49 |     2.4  |                  3 |
| even - mhddos                           |     198 | 2025-09-29 00:13 | 2025-09-29 03:08 |     2.93 |                  1 |
| fragmented / malformed packets hping3   |     178 | 2025-09-23 04:40 | 2025-09-23 09:37 |     4.94 |                  1 |
| get flood - mhddos                      |      20 | 2025-09-27 18:39 | 2025-09-27 21:09 |     2.52 |                  3 |
| get flood - wrk                         |       2 | 2025-09-23 14:45 | 2025-09-23 14:45 |     0    |                  1 |
| head - mhddos                           |      18 | 2025-09-28 17:32 | 2025-09-28 20:17 |     2.76 |                  3 |
| killer - mhddos                         |     153 | 2025-09-29 06:51 | 2025-09-29 09:45 |     2.9  |                  1 |
| post flood - mhddos                     |     115 | 2025-09-28 00:50 | 2025-09-28 03:47 |     2.96 |                  2 |
| rhex - mhddos                           |      97 | 2025-09-28 07:32 | 2025-09-28 10:24 |     2.87 |                  2 |
| slowloris (slow headers) - slowhttptest |     244 | 2025-09-30 01:01 | 2025-09-30 04:18 |     3.28 |                  1 |
| slowloris-type-2                        |     191 | 2025-09-30 04:40 | 2025-09-30 07:39 |     2.98 |                  1 |
| slowloris-type-3                        |     205 | 2025-09-30 08:01 | 2025-09-30 10:55 |     2.9  |                  2 |
| slowloris-type-4                        |      48 | 2025-09-30 11:38 | 2025-09-30 12:27 |     0.81 |                  1 |
| spoofed-source syn - hping3             |      97 | 2025-09-23 10:01 | 2025-09-23 14:24 |     4.38 |                  2 |
| stress - mhddos                         |      42 | 2025-09-28 10:53 | 2025-09-28 13:36 |     2.73 |                  1 |
| syn flood - hping3                      |     216 | 2025-09-22 23:48 | 2025-09-23 04:13 |     4.41 |                  1 |
| tor - mhddos                            |      73 | 2025-09-29 10:10 | 2025-09-29 13:03 |     2.89 |                  2 |

382 attack bins of 5 min; 31.14% of benign flows fall inside them. Classifier, benign inside vs. outside attack windows:

- all benign: auroc 0.9558, tpr_1pct 0.6535, n_test 200000
- hour-of-day matched: auroc 0.9485, tpr_1pct 0.5979, n_test 200000

## T5 random vs. time-blocked split (attack vs. benign, gradient boosting)

**Features as released**

| Split | AUROC | TPR@1%FPR | test flows | blocks |
|---|---|---|---|---|
| random | 0.9105 | 0.8855 | 200000 |  |
| blocked_1min | 0.9464 | 0.9057 | 200708 | 17920 |
| blocked_10min | 0.5438 | 0.5098 | 179566 | 1876 |
| blocked_60min | 0.8991 | 0.8785 | 150701 | 314 |

- gap 1min: {'auroc': -0.0359, 'tpr_1pct': -0.0202}
- gap 10min: {'auroc': 0.3667, 'tpr_1pct': 0.3757}
- gap 60min: {'auroc': 0.0114, 'tpr_1pct': 0.007}

**Features epoch -> 0**

| Split | AUROC | TPR@1%FPR | test flows | blocks |
|---|---|---|---|---|
| random | 0.9888 | 0.955 | 200000 |  |
| blocked_1min | 0.9861 | 0.9536 | 200708 | 17920 |
| blocked_10min | 0.9875 | 0.9505 | 179566 | 1876 |
| blocked_60min | 0.9831 | 0.9539 | 150701 | 314 |

- gap 1min: {'auroc': 0.0027, 'tpr_1pct': 0.0014}
- gap 10min: {'auroc': 0.0013, 'tpr_1pct': 0.0045}
- gap 60min: {'auroc': 0.0057, 'tpr_1pct': 0.0011}

## Time oracle (label from capture time alone)

- random split: auroc 0.9136, tpr_1pct 0.1114, n_test 200000
- 10-min blocked split: auroc 0.892, tpr_1pct 0.0864, n_test 179566
- hour of day only: auroc 0.7462, tpr_1pct 0.0387, n_test 200000

Per attack label (vs. benign, random split):

|                                         |   n |   auroc |   tpr_1pct |
|:----------------------------------------|----:|--------:|-----------:|
| slowloris (slow headers) - slowhttptest | 244 |  0.9931 |     0.7213 |
| apache - mhddos                         | 242 |  0.9421 |     0.3306 |
| syn flood - hping3                      | 216 |  0.9806 |     0.4815 |
| slowloris-type-3                        | 205 |  0.9353 |     0.4314 |
| even - mhddos                           | 198 |  0.9944 |     0.5758 |
| slowloris-type-2                        | 191 |  0.5778 |     0.5789 |
| fragmented / malformed packets hping3   | 178 |  0.9952 |     0.9775 |
| killer - mhddos                         | 153 |  0.9937 |     0.5921 |
| cfbuam - mhddos                         | 141 |  0.2858 |     0.2857 |
| cookie - mhddos                         | 124 |  0.9977 |     1      |
| post flood - mhddos                     | 115 |  0.9916 |     0.4386 |
| spoofed-source syn - hping3             |  97 |  0.9948 |     0.7917 |
| rhex - mhddos                           |  97 |  0.9921 |     0.625  |
| bot - mhddos                            |  88 |  0.9938 |     0.5909 |
| tor - mhddos                            |  73 |  0.3614 |     0.3611 |

_Runtime (s): {'T1': 8.2, 'T2': 39.2, 'T3': 23.9, 'T4': 24.1, 'T5': 62.6, 'oracle': 20.0}; sampling 1934.8 s._
