# Attack time-window check: bccc-cpacket-cloud-ddos-2024

Generated 2026-12-17 17:30 by `scripts/time_window_check.py`.

## Part 1: attack windows and benign traffic inside them

Windows per attack scenario: 0.5th to 99.5th percentile of its flow timestamps (UTC). Benign flows inside any window count as in-window.

| scenario                 | start       | end         |      n |
|:-------------------------|:------------|:------------|-------:|
| attack-tcp-valid-syn     | 12-18 08:56 | 12-18 09:29 |   8043 |
| attack-tcp-bypass-v1     | 12-18 09:32 | 12-18 09:56 | 138368 |
| attack-killall-v2        | 12-18 10:00 | 12-18 10:29 |   6033 |
| attack-tcp-igmp          | 12-18 10:30 | 12-18 10:59 |   7251 |
| attack-tcp-syn           | 12-18 11:00 | 12-18 11:29 |   6953 |
| attack-killer-tcp        | 12-18 11:30 | 12-18 11:59 |   6254 |
| attack-tcp-control       | 12-18 13:00 | 12-18 13:29 |   5744 |
| attack-tcp-flag-mix      | 12-18 13:30 | 12-18 13:59 |   7416 |
| attack-tcp-flag-syn      | 12-18 14:00 | 12-18 14:29 |   7845 |
| attack-tcp-flag-ack      | 12-18 14:30 | 12-18 14:59 |  10683 |
| attack-tcp-flag-syn-ack  | 12-18 15:00 | 12-18 15:29 |   8204 |
| attack-tcp-flag-ack-psh  | 12-18 15:30 | 12-18 15:59 |   7482 |
| attack-tcp-flag-rst-ack  | 12-19 09:00 | 12-19 09:29 |   1445 |
| attack-tcp-flag-syn-tfo  | 12-19 09:30 | 12-19 09:59 |   3631 |
| attack-tcp-flag-syn-time | 12-19 10:00 | 12-19 10:29 |   1360 |
| attack-tcp-flag-osyn     | 12-19 10:30 | 12-19 10:59 |    867 |
| attack-tcp-flag-osynp    | 12-19 11:00 | 12-19 11:29 |    890 |

Benign flows with a timestamp: 413,199; in-window: 65,932 (16.0%); same hours of day (8:00 to 16:00 UTC) outside the windows: 245,888.

### Benign activity mix (share of benign flows)

|                            |   in-window |   outside |   same hours, outside |
|:---------------------------|------------:|----------:|----------------------:|
| benign                     |        41   |      79.3 |                  80   |
| benign-email-receive       |         0.4 |       0.3 |                   0.3 |
| benign-email-send          |         0.6 |       0.4 |                   0.5 |
| benign-ftp                 |         0   |       0.1 |                   0.2 |
| benign-ssh                 |         0.2 |       0.8 |                   1   |
| benign-systemic            |        29.8 |       8.2 |                   7.3 |
| benign-telnet              |         0.3 |       1.3 |                   1.4 |
| benign-web_browsing_http-s |        27.6 |       9.5 |                   9.3 |

### Can benign in-window flows be told apart from the rest?

A gradient-boosted classifier on the model features, trained on half the sample and scored on the other half. AUROC near 0.5: no window signal. High (a) and low (b): the difference is time of day. High (b): something specific to the attack windows (e.g. side effects of the attack on benign traffic, or scheduled benign activity), which a detector could exploit.

| comparison                                           |   n in-window |   n comparison |   AUROC (HistGB, held-out half) | top single features (AUROC)                                                                                                                      |
|:-----------------------------------------------------|--------------:|---------------:|--------------------------------:|:-------------------------------------------------------------------------------------------------------------------------------------------------|
| (a) in-window vs. all other benign                   |         50000 |          50000 |                           0.909 | ack_flag_counts (0.72), syn_flag_percentage_in_total (0.29), cov_header_bytes (0.71), skewness_header_bytes (0.71), variance_header_bytes (0.71) |
| (b) in-window vs. same hours of day, outside windows |         50000 |          50000 |                           0.929 | ack_flag_counts (0.73), cov_header_bytes (0.72), skewness_header_bytes (0.72), syn_flag_percentage_in_total (0.28), variance_header_bytes (0.72) |

## Part 2: detector false positives inside vs. outside the attack windows

Threshold at FPR 0.01 on benign validation flows, as in the main results. Mean over seeds and folds. A ratio well above 1 means the detector flags benign traffic more often while attacks were running. `FPR in held-out window` uses only the windows of the attack held out in that fold: a detector that keys on time flags benign traffic there too.

| protocol   | model             |   FPR outside |   FPR in-window |   ratio in/out |   FPR in held-out window |
|:-----------|:------------------|--------------:|----------------:|---------------:|-------------------------:|
| family     | iforest           |        0.0084 |          0.0205 |         2.4591 |                   0.0208 |
| family     | logreg            |        0.0078 |          0.0192 |         2.4975 |                   0.0224 |
| family     | mlp               |        0.0078 |          0.0192 |         2.4855 |                   0.0217 |
| family     | rf                |        0.0077 |          0.0205 |         2.6491 |                   0.0213 |
| family     | xgb               |        0.0079 |          0.0214 |         2.6893 |                   0.0242 |
| family     | xgb@compact     |        0.0079 |          0.0222 |         2.8016 |                   0.0259 |
| random     | iforest           |        0.0075 |          0.0179 |         2.4068 |                          |
| random     | logreg            |        0.0082 |          0.0182 |         2.2247 |                          |
| random     | mlp               |        0.0083 |          0.0184 |         2.2307 |                          |
| random     | rf                |        0.0082 |          0.0193 |         2.3478 |                          |
| random     | xgb               |        0.0077 |          0.0203 |         2.6493 |                          |
| random     | xgb@compact     |        0.0075 |          0.0215 |         2.8739 |                          |
| scenario   | iforest           |        0.0083 |          0.0196 |         2.3732 |                   0.0205 |
| scenario   | logreg            |        0.0086 |          0.0194 |         2.2833 |                   0.0196 |
| scenario   | mlp               |        0.0081 |          0.0197 |         2.4449 |                   0.0203 |
| scenario   | rf                |        0.0083 |          0.0212 |         2.5626 |                   0.0232 |
| scenario   | xgb               |        0.0076 |          0.0208 |         2.7272 |                   0.022  |
| scenario   | xgb@compact     |        0.0075 |          0.0213 |         2.8454 |                   0.022  |

### Family folds

| fold    | model             |   FPR outside |   FPR in-window |   ratio in/out |   FPR in held-out window |   n in-window |   n held-out window |
|:--------|:------------------|--------------:|----------------:|---------------:|-------------------------:|--------------:|--------------------:|
| ack_rst | iforest           |        0.0086 |          0.0209 |         2.4243 |                   0.0303 |         13008 |                2620 |
| ack_rst | logreg            |        0.0075 |          0.0162 |         2.1645 |                   0.0179 |         13008 |                2620 |
| ack_rst | mlp               |        0.0071 |          0.0193 |         2.7389 |                   0.018  |         13008 |                2620 |
| ack_rst | rf                |        0.0079 |          0.0209 |         2.6556 |                   0.0207 |         13008 |                2620 |
| ack_rst | xgb               |        0.008  |          0.0218 |         2.7135 |                   0.0162 |         13008 |                2620 |
| ack_rst | xgb@compact     |        0.008  |          0.0221 |         2.7533 |                   0.0159 |         13008 |                2620 |
| bypass  | iforest           |        0.0076 |          0.0189 |         2.5076 |                   0.0146 |         13008 |                 777 |
| bypass  | logreg            |        0.007  |          0.026  |         3.7278 |                   0.0416 |         13008 |                 777 |
| bypass  | mlp               |        0.008  |          0.0215 |         2.7092 |                   0.033  |         13008 |                 777 |
| bypass  | rf                |        0.0079 |          0.0242 |         3.0715 |                   0.028  |         13008 |                 777 |
| bypass  | xgb               |        0.0082 |          0.0228 |         2.7758 |                   0.0362 |         13008 |                 777 |
| bypass  | xgb@compact     |        0.0082 |          0.0237 |         2.906  |                   0.0416 |         13008 |                 777 |
| misc    | iforest           |        0.0083 |          0.0201 |         2.4413 |                   0.0209 |         13008 |                3501 |
| misc    | logreg            |        0.0082 |          0.0176 |         2.1368 |                   0.0119 |         13008 |                3501 |
| misc    | mlp               |        0.0079 |          0.0195 |         2.4535 |                   0.0209 |         13008 |                3501 |
| misc    | rf                |        0.0078 |          0.0195 |         2.4942 |                   0.0212 |         13008 |                3501 |
| misc    | xgb               |        0.0078 |          0.0205 |         2.6095 |                   0.0263 |         13008 |                3501 |
| misc    | xgb@compact     |        0.0079 |          0.0217 |         2.7478 |                   0.0263 |         13008 |                3501 |
| syn     | iforest           |        0.009  |          0.0221 |         2.4631 |                   0.0175 |         13008 |                6110 |
| syn     | logreg            |        0.0087 |          0.017  |         1.9608 |                   0.0181 |         13008 |                6110 |
| syn     | mlp               |        0.0081 |          0.0164 |         2.0405 |                   0.0148 |         13008 |                6110 |
| syn     | rf                |        0.0074 |          0.0175 |         2.3751 |                   0.0154 |         13008 |                6110 |
| syn     | xgb               |        0.0077 |          0.0205 |         2.6585 |                   0.0182 |         13008 |                6110 |
| syn     | xgb@compact     |        0.0076 |          0.0212 |         2.7991 |                   0.0198 |         13008 |                6110 |
