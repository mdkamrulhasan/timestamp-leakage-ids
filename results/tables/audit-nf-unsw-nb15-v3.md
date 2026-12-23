# Leak audit: NF-UNSW-NB15-v3 (NetFlow v3)

Meter: nProbe (NetFlow v3). 1 file(s), 0.6 GB, 2,365,424 rows; sample 0.05 (seed 0): **118,280 flows** (6,393 attack), 47 numeric features.
Label column `attack` (config); capture time `flow_start_milliseconds` (ms); 0 rows dropped (repeated headers, empty or excluded labels); 0 timestamps outside 1995-2035 ignored.


## Summary

| Channel | Flag | Key number |
|---|---|---|
| T1 explicit time | present | columns: flow_end_milliseconds, flow_start_milliseconds; missed by the usual drop list: flow_end_milliseconds, flow_start_milliseconds |
| T2 sentinel | clean | flows with a feature equal to their own capture time: 0.00% (any epoch value: 0.00%) |
| T3 monotone proxy | clean | max abs Spearman rho 0.0432; benign time R^2 0.0113 |
| T4 schedule | risk | benign in-window AUROC 0.5854 (hour-matched 0.7503) |
| T5 split | low | random minus 10-min-blocked TPR@1%FPR -0.0003 |
| Time oracle | weak | AUROC from capture time alone 0.7527 |

## T1 explicit time columns

| column                  | numeric   |   spearman_with_time | caught_by_default_drop   |
|:------------------------|:----------|---------------------:|:-------------------------|
| flow_end_milliseconds   | True      |                    1 | False                    |
| flow_start_milliseconds | True      |                    1 | False                    |

## T2 features holding absolute time

Window: capture period +/- 30 days (2014-12-23 11:51 .. 2015-03-20 12:27).
- Suspect columns (>= 0.1% of values equal the flow's capture time): none
- Flows on the diagonal: benign 0.00%, attack 0.00%

_no feature takes epoch-like values_

## T3 monotone proxies

- Benign capture time from all features: `{'r2_benign_time': 0.0113, 'mae_hours': 312.54, 'span_hours': 648.7, 'n': 100000, 'top_features': {'dns_ttl_answer': 0.259, 'dst_to_src_second_bytes': 0.069, 'tcp_flags': 0.069, 'duration_in': 0.067, 'l7_proto': 0.065}}`
- File order vs. capture time (Spearman, weighted over files): -0.6307

Top features by |Spearman rho| with capture time (benign flows):

|                            |     rho |
|:---------------------------|--------:|
| min_ttl                    | -0.0432 |
| l7_proto                   |  0.024  |
| src_to_dst_avg_throughput  |  0.0193 |
| min_ip_pkt_len             | -0.0188 |
| flow_duration_milliseconds | -0.0186 |
| dns_ttl_answer             |  0.0177 |
| dns_query_type             |  0.0175 |
| dst_to_src_iat_avg         | -0.0168 |
| src_to_dst_iat_max         | -0.0165 |
| dst_to_src_iat_max         | -0.0159 |

## T4 capture schedule

| label          |   count | start            | end              |   span_h |   windows_gap30min |
|:---------------|--------:|:-----------------|:-----------------|---------:|-------------------:|
| analysis       |      57 | 2015-01-22 13:20 | 2015-02-18 12:15 |   646.92 |                  7 |
| backdoor       |     201 | 2015-01-22 12:20 | 2015-02-18 12:29 |   648.15 |                 11 |
| benign         |  111887 | 2015-01-22 11:50 | 2015-02-18 12:29 |   648.65 |                  2 |
| dos            |     278 | 2015-01-22 11:52 | 2015-02-18 12:21 |   648.5  |                  2 |
| exploits       |    2121 | 2015-01-22 11:51 | 2015-02-18 12:22 |   648.52 |                  2 |
| fuzzers        |    1730 | 2015-01-22 11:54 | 2015-02-18 12:19 |   648.42 |                  2 |
| generic        |     979 | 2015-01-22 11:59 | 2015-02-18 12:22 |   648.37 |                  2 |
| reconnaissance |     880 | 2015-01-22 11:53 | 2015-02-18 12:15 |   648.37 |                  2 |
| shellcode      |     142 | 2015-01-22 12:05 | 2015-02-18 12:19 |   648.23 |                  6 |
| worms          |       5 | 2015-01-22 12:59 | 2015-02-18 11:08 |   646.14 |                  5 |

169 attack bins of 5 min; 57.89% of benign flows fall inside them. Classifier, benign inside vs. outside attack windows:

- all benign: auroc 0.5854, tpr_1pct 0.0499, n_test 55944
- hour-of-day matched: auroc 0.7503, tpr_1pct 0.2192, n_test 2682

## T5 random vs. time-blocked split (attack vs. benign, gradient boosting)

**Features as released**

| Split | AUROC | TPR@1%FPR | test flows | blocks |
|---|---|---|---|---|
| random | 0.9997 | 0.9997 | 59140 |  |
| blocked_1min | 1.0 | 1.0 | 56919 | 1458 |
| blocked_10min | 1.0 | 1.0 | 54095 | 149 |
| blocked_60min | 1.0 | 1.0 | 48874 | 26 |

- gap 1min: {'auroc': -0.0003, 'tpr_1pct': -0.0003}
- gap 10min: {'auroc': -0.0003, 'tpr_1pct': -0.0003}
- gap 60min: {'auroc': -0.0003, 'tpr_1pct': -0.0003}

## Time oracle (label from capture time alone)

- random split: auroc 0.7527, tpr_1pct 0.0194, n_test 59140
- 10-min blocked split: auroc 0.7611, tpr_1pct 0.0, n_test 54095
- hour of day only: auroc 0.7526, tpr_1pct 0.02, n_test 59140

Per attack label (vs. benign, random split):

|                |    n |   auroc |   tpr_1pct |
|:---------------|-----:|--------:|-----------:|
| exploits       | 2121 |  0.7367 |     0.0245 |
| fuzzers        | 1730 |  0.8055 |     0.0254 |
| generic        |  979 |  0.8382 |     0.0286 |
| reconnaissance |  880 |  0.7575 |     0.0341 |
| dos            |  278 |  0.7537 |     0.1079 |
| backdoor       |  201 |  0.9498 |     0.4    |
| shellcode      |  142 |  0.786  |     0.2113 |
| analysis       |   57 |  0.9368 |     0.2414 |

_Runtime (s): {'T1': 0.1, 'T2': 0.0, 'T3': 5.2, 'T4': 1.8, 'T5': 2.7, 'oracle': 4.7}; sampling 4.4 s._
