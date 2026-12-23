# k-NN scores on the held-out bypass fold

Means over seeds.

Detection (%) at a benign false-positive rate of:

| data, input | 0.1% | 0.5% | 1% | 1.5% | 2% | 3% | 5% | 10% |
|---|---|---|---|---|---|---|---|---|
| fixed raw | 3.8 | 4.0 | 4.0 | 4.2 | 4.3 | 36.1 | 67.8 | 67.9 |
| fixed slog | 3.8 | 3.9 | 4.0 | 4.1 | 4.3 | 36.1 | 67.8 | 67.9 |
| fixed quantile | 3.8 | 3.9 | 4.0 | 4.1 | 4.3 | 36.1 | 67.8 | 67.9 |
| leaky raw | 4.0 | 67.2 | 98.9 | 98.9 | 99.0 | 99.1 | 99.3 | 99.4 |
| leaky slog | 67.1 | 67.3 | 99.1 | 99.4 | 99.5 | 99.5 | 99.7 | 99.8 |
| leaky quantile | 3.9 | 4.0 | 4.1 | 35.7 | 35.8 | 67.5 | 99.2 | 99.4 |

Scores, and the benign validation flows at or above the 1% threshold. 'Near an attack' = captured within 5 min of a training attack.

| data, input | seeds | 1% threshold | held-out score, 5/25/50/75/95th percentile | FPR to detect half | FPR to detect 90% | all benign near an attack % | top benign near an attack % |
|---|---|---|---|---|---|---|---|
| fixed raw | 3 | 0.622 | 0.40 / 0.40 / 0.40 / 0.40 / 0.40 | 9.71% | 9.71% | 16.0 | 35.8 |
| fixed slog | 3 | 0.622 | 0.40 / 0.40 / 0.40 / 0.40 / 0.40 | 9.82% | 9.82% | 16.0 | 37.1 |
| fixed quantile | 3 | 0.620 | 0.40 / 0.40 / 0.40 / 0.40 / 0.41 | 9.90% | 9.90% | 16.0 | 36.8 |
| leaky raw | 3 | 0.824 | 0.93 / 0.93 / 0.94 / 0.94 / 0.94 | 0.42% | 0.43% | 16.0 | 76.6 |
| leaky slog | 3 | 0.823 | 0.97 / 0.97 / 0.97 / 0.97 / 0.97 | 0.21% | 0.21% | 16.0 | 63.2 |
| leaky quantile | 3 | 0.773 | 0.54 / 0.54 / 0.55 / 0.55 / 0.55 | 2.31% | 2.32% | 16.0 | 93.3 |
