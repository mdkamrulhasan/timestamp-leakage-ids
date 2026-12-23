# Scenario similarity: bccc-cpacket-cloud-ddos-2024

Up to 3000 flows per scenario, signed-log standardized features. Clusters cut at k=4.

- Adjusted Rand index vs. families: profile clustering **0.021**, confusion clustering **0.136** (1 = identical, 0 = chance).
- Scenario classifier accuracy on held-out half: 0.338

|                   | family   |   profile cluster | nearest (profile)   |   confusion cluster | most confused with   |   share confused |
|:------------------|:---------|------------------:|:--------------------|--------------------:|:---------------------|-----------------:|
| killall-v2        | misc     |                 3 | killer-tcp          |                   2 | killer-tcp           |            0.697 |
| killer-tcp        | misc     |                 3 | killall-v2          |                   2 | killall-v2           |            0.749 |
| tcp-bypass-v1     | bypass   |                 2 | tcp-flag-osyn       |                   4 | killall-v2           |            0.054 |
| tcp-control       | misc     |                 3 | tcp-flag-syn-ack    |                   3 | killall-v2           |            0.691 |
| tcp-flag-ack      | ack_rst  |                 3 | tcp-flag-mix        |                   3 | tcp-flag-syn-ack     |            0.698 |
| tcp-flag-ack-psh  | ack_rst  |                 3 | tcp-valid-syn       |                   3 | tcp-flag-syn-ack     |            0.79  |
| tcp-flag-mix      | ack_rst  |                 3 | tcp-control         |                   3 | tcp-control          |            0.769 |
| tcp-flag-osyn     | syn      |                 1 | tcp-flag-osynp      |                   1 | tcp-flag-syn-time    |            0.786 |
| tcp-flag-osynp    | syn      |                 1 | tcp-flag-syn-time   |                   1 | tcp-flag-osyn        |            0.773 |
| tcp-flag-rst-ack  | ack_rst  |                 3 | tcp-flag-ack        |                   1 | tcp-flag-syn-tfo     |            0.439 |
| tcp-flag-syn      | syn      |                 3 | tcp-igmp            |                   3 | killall-v2           |            0.831 |
| tcp-flag-syn-ack  | syn      |                 3 | tcp-control         |                   3 | tcp-flag-ack         |            0.819 |
| tcp-flag-syn-tfo  | syn      |                 4 | tcp-flag-ack        |                   1 | tcp-flag-syn-time    |            0.274 |
| tcp-flag-syn-time | syn      |                 1 | tcp-flag-osynp      |                   1 | tcp-flag-osyn        |            0.576 |
| tcp-igmp          | misc     |                 3 | tcp-syn             |                   2 | killall-v2           |            0.845 |
| tcp-syn           | syn      |                 3 | tcp-igmp            |                   2 | killall-v2           |            0.782 |
| tcp-valid-syn     | syn      |                 3 | tcp-flag-ack-psh    |                   2 | killall-v2           |            0.682 |

## Confusion between scenarios (row = true, share of its flows)

| true              |   killall-v2 |   killer-tcp |   tcp-bypass-v1 |   tcp-control |   tcp-flag-ack |   tcp-flag-ack-psh |   tcp-flag-mix |   tcp-flag-osyn |   tcp-flag-osynp |   tcp-flag-rst-ack |   tcp-flag-syn |   tcp-flag-syn-ack |   tcp-flag-syn-tfo |   tcp-flag-syn-time |   tcp-igmp |   tcp-syn |   tcp-valid-syn |
|:------------------|-------------:|-------------:|----------------:|--------------:|---------------:|-------------------:|---------------:|----------------:|-----------------:|-------------------:|---------------:|-------------------:|-------------------:|--------------------:|-----------:|----------:|----------------:|
| killall-v2        |         0.3  |         0.14 |            0    |          0.05 |           0.01 |               0.03 |           0.03 |            0.02 |             0.01 |               0.02 |           0.03 |               0.02 |               0.01 |                0.05 |       0.09 |      0.06 |            0.11 |
| killer-tcp        |         0.23 |         0.25 |            0    |          0.04 |           0.01 |               0.03 |           0.03 |            0.03 |             0.01 |               0.03 |           0.03 |               0.03 |               0.01 |                0.02 |       0.1  |      0.06 |            0.08 |
| tcp-bypass-v1     |         0.01 |         0.01 |            0.95 |          0    |           0    |               0    |           0    |            0    |             0    |               0    |           0    |               0    |               0    |                0    |       0.01 |      0    |            0.01 |
| tcp-control       |         0.13 |         0.07 |            0    |          0.31 |           0.03 |               0.06 |           0.12 |            0.03 |             0.01 |               0.02 |           0.05 |               0.04 |               0.01 |                0.05 |       0.03 |      0.03 |            0.02 |
| tcp-flag-ack      |         0.11 |         0.04 |            0    |          0.05 |           0.3  |               0.09 |           0.05 |            0.01 |             0.01 |               0.01 |           0.1  |               0.12 |               0    |                0.01 |       0.04 |      0.04 |            0.02 |
| tcp-flag-ack-psh  |         0.13 |         0.05 |            0    |          0.07 |           0.06 |               0.21 |           0.07 |            0.02 |             0.01 |               0.02 |           0.08 |               0.17 |               0    |                0.03 |       0.04 |      0.02 |            0.03 |
| tcp-flag-mix      |         0.12 |         0.05 |            0    |          0.19 |           0.03 |               0.09 |           0.23 |            0.03 |             0.01 |               0.02 |           0.07 |               0.06 |               0.01 |                0.02 |       0.02 |      0.02 |            0.03 |
| tcp-flag-osyn     |         0.07 |         0.04 |            0    |          0.06 |           0    |               0.01 |           0.03 |            0.21 |             0.09 |               0.13 |           0.01 |               0    |               0.03 |                0.28 |       0.03 |      0.01 |            0    |
| tcp-flag-osynp    |         0.03 |         0.06 |            0    |          0.02 |           0    |               0.01 |           0.04 |            0.19 |             0.23 |               0.15 |           0.01 |               0.01 |               0.03 |                0.18 |       0.02 |      0.01 |            0.01 |
| tcp-flag-rst-ack  |         0.01 |         0.03 |            0    |          0.02 |           0    |               0    |           0.02 |            0.08 |             0.04 |               0.56 |           0.01 |               0.01 |               0.13 |                0.07 |       0.01 |      0.01 |            0.01 |
| tcp-flag-syn      |         0.14 |         0.04 |            0    |          0.09 |           0.06 |               0.1  |           0.08 |            0.02 |             0.01 |               0.02 |           0.17 |               0.09 |               0    |                0.02 |       0.06 |      0.07 |            0.03 |
| tcp-flag-syn-ack  |         0.15 |         0.05 |            0    |          0.04 |           0.17 |               0.16 |           0.04 |            0.01 |             0.02 |               0.02 |           0.06 |               0.18 |               0.01 |                0.01 |       0.03 |      0.03 |            0.03 |
| tcp-flag-syn-tfo  |         0.03 |         0.01 |            0    |          0.01 |           0    |               0    |           0.01 |            0.04 |             0.02 |               0.07 |           0    |               0    |               0.73 |                0.08 |       0    |      0    |            0    |
| tcp-flag-syn-time |         0.09 |         0.03 |            0    |          0.02 |           0    |               0.01 |           0.03 |            0.12 |             0.07 |               0.1  |           0.01 |               0    |               0.08 |                0.42 |       0.01 |      0.01 |            0    |
| tcp-igmp          |         0.2  |         0.15 |            0    |          0.03 |           0.02 |               0.05 |           0.02 |            0.02 |             0.01 |               0.01 |           0.06 |               0.02 |               0    |                0.03 |       0.15 |      0.13 |            0.09 |
| tcp-syn           |         0.18 |         0.15 |            0    |          0.03 |           0.02 |               0.03 |           0.03 |            0.02 |             0.01 |               0.02 |           0.05 |               0.03 |               0    |                0.02 |       0.12 |      0.22 |            0.08 |
| tcp-valid-syn     |         0.22 |         0.12 |            0    |          0.03 |           0.01 |               0.03 |           0.02 |            0.01 |             0.01 |               0.02 |           0.02 |               0.03 |               0    |                0.01 |       0.08 |      0.06 |            0.32 |
