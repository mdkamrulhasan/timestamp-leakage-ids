# Baseline diagnostics: bccc-cpacket-cloud-ddos-2024

Generated 2026-12-17 16:20 by `scripts/diagnose_baselines.py`. Detection threshold: FPR 0.01 on benign validation flows.

## 1. Seed instability

Runs whose detection rate differs by more than 0.1 between training seeds. Splits are fixed, so this is model variance only.

| protocol   | fold                    | model   | metric           | per seed                     |
|:-----------|:------------------------|:--------|:-----------------|:-----------------------------|
| family     | syn                     | mlp     | tpr_unseen@0.001 | s0=0.701, s1=0.715, s2=0.500 |
| scenario   | attack-killall-v2       | mlp     | tpr_unseen@0.001 | s0=0.697, s1=0.511, s2=0.684 |
| scenario   | attack-tcp-control      | mlp     | tpr_unseen@0.001 | s0=0.312, s1=0.611, s2=0.651 |
| scenario   | attack-tcp-flag-mix     | mlp     | tpr_unseen@0.001 | s0=0.687, s1=0.602, s2=0.538 |
| scenario   | attack-tcp-flag-rst-ack | mlp     | tpr_unseen@0.01  | s0=0.510, s1=0.306, s2=0.269 |
| scenario   | attack-tcp-flag-syn-ack | mlp     | tpr_unseen@0.001 | s0=0.644, s1=0.798, s2=0.743 |
| scenario   | attack-tcp-igmp         | mlp     | tpr_unseen@0.001 | s0=0.597, s1=0.439, s2=0.660 |
| scenario   | attack-tcp-valid-syn    | mlp     | tpr_unseen@0.001 | s0=0.664, s1=0.431, s2=0.813 |

## 2. Bootstrap confidence intervals

Detection rate at FPR 0.01 with 95% bootstrap CIs (1000 replicates). Each replicate resamples the scored attack flows and the benign validation flows that set the threshold, and averages over training seeds. Δ is the paired difference against `xgb` (same replicates); `*` marks a CI that excludes 0. Averages over held-out groups reflect sampling within folds only, not the choice of folds.

### random

| fold   | model             | TPR@0.01 [95% CI]    | Δ vs xgb                  |
|:-------|:------------------|:---------------------|:--------------------------|
| all    | logreg            | 0.871 [0.867, 0.877] | -0.046 [-0.050, -0.041] * |
| all    | rf                | 0.912 [0.909, 0.915] | -0.006 [-0.007, -0.004] * |
| all    | xgb               | 0.918 [0.915, 0.921] |                           |
| all    | mlp               | 0.908 [0.904, 0.911] | -0.010 [-0.012, -0.008] * |
| all    | iforest           | 0.002 [0.002, 0.003] | -0.915 [-0.918, -0.912] * |
| all    | xgb@compact     | 0.914 [0.911, 0.917] | -0.004 [-0.005, -0.003] * |

### family

| fold    | model             | TPR@0.01 [95% CI]    | Δ vs xgb                  |
|:--------|:------------------|:---------------------|:--------------------------|
| ack_rst | logreg            | 0.692 [0.686, 0.699] | -0.134 [-0.141, -0.127] * |
| ack_rst | rf                | 0.796 [0.789, 0.803] | -0.030 [-0.034, -0.026] * |
| ack_rst | xgb               | 0.826 [0.820, 0.833] |                           |
| ack_rst | mlp               | 0.785 [0.778, 0.791] | -0.042 [-0.047, -0.037] * |
| ack_rst | iforest           | 0.003 [0.003, 0.004] | -0.823 [-0.830, -0.816] * |
| ack_rst | xgb@compact     | 0.818 [0.812, 0.825] | -0.008 [-0.011, -0.006] * |
| bypass  | logreg            | 0.039 [0.038, 0.040] | -0.004 [-0.005, -0.003] * |
| bypass  | rf                | 0.042 [0.041, 0.044] | -0.001 [-0.001, -0.001] * |
| bypass  | xgb               | 0.043 [0.042, 0.045] |                           |
| bypass  | mlp               | 0.042 [0.041, 0.044] | -0.001 [-0.001, -0.001] * |
| bypass  | iforest           | 0.000 [0.000, 0.000] | -0.043 [-0.044, -0.042] * |
| bypass  | xgb@compact     | 0.043 [0.042, 0.044] | -0.000 [-0.000, +0.000]   |
| misc    | logreg            | 0.681 [0.671, 0.693] | -0.115 [-0.126, -0.104] * |
| misc    | rf                | 0.766 [0.757, 0.775] | -0.030 [-0.036, -0.025] * |
| misc    | xgb               | 0.796 [0.789, 0.805] |                           |
| misc    | mlp               | 0.758 [0.750, 0.767] | -0.038 [-0.045, -0.032] * |
| misc    | iforest           | 0.009 [0.008, 0.011] | -0.787 [-0.796, -0.779] * |
| misc    | xgb@compact     | 0.786 [0.778, 0.794] | -0.010 [-0.013, -0.007] * |
| syn     | logreg            | 0.686 [0.673, 0.701] | -0.098 [-0.110, -0.084] * |
| syn     | rf                | 0.765 [0.758, 0.771] | -0.020 [-0.024, -0.015] * |
| syn     | xgb               | 0.784 [0.778, 0.791] |                           |
| syn     | mlp               | 0.761 [0.754, 0.767] | -0.023 [-0.028, -0.019] * |
| syn     | iforest           | 0.007 [0.006, 0.008] | -0.777 [-0.784, -0.770] * |
| syn     | xgb@compact     | 0.770 [0.764, 0.777] | -0.014 [-0.016, -0.012] * |

### family: average over held-out groups

| model             | mean TPR@0.01 [95% CI]   | Δ vs xgb                  |
|:------------------|:-------------------------|:--------------------------|
| logreg            | 0.525 [0.520, 0.530]     | -0.088 [-0.092, -0.083] * |
| rf                | 0.592 [0.589, 0.596]     | -0.020 [-0.023, -0.018] * |
| xgb               | 0.613 [0.610, 0.616]     |                           |
| mlp               | 0.586 [0.583, 0.590]     | -0.026 [-0.028, -0.024] * |
| iforest           | 0.005 [0.005, 0.005]     | -0.608 [-0.611, -0.605] * |
| xgb@compact     | 0.604 [0.602, 0.608]     | -0.008 [-0.009, -0.007] * |

### scenario

| fold                     | model             | TPR@0.01 [95% CI]    | Δ vs xgb                  |
|:-------------------------|:------------------|:---------------------|:--------------------------|
| attack-killall-v2        | logreg            | 0.711 [0.698, 0.723] | -0.088 [-0.099, -0.079] * |
| attack-killall-v2        | rf                | 0.773 [0.762, 0.785] | -0.026 [-0.033, -0.020] * |
| attack-killall-v2        | xgb               | 0.799 [0.788, 0.810] |                           |
| attack-killall-v2        | mlp               | 0.771 [0.759, 0.782] | -0.028 [-0.035, -0.023] * |
| attack-killall-v2        | iforest           | 0.019 [0.015, 0.023] | -0.780 [-0.792, -0.768] * |
| attack-killall-v2        | xgb@compact     | 0.792 [0.781, 0.803] | -0.007 [-0.010, -0.004] * |
| attack-killer-tcp        | logreg            | 0.706 [0.693, 0.718] | -0.074 [-0.083, -0.065] * |
| attack-killer-tcp        | rf                | 0.752 [0.741, 0.764] | -0.028 [-0.034, -0.021] * |
| attack-killer-tcp        | xgb               | 0.780 [0.769, 0.790] |                           |
| attack-killer-tcp        | mlp               | 0.758 [0.748, 0.769] | -0.021 [-0.026, -0.016] * |
| attack-killer-tcp        | iforest           | 0.002 [0.001, 0.003] | -0.778 [-0.789, -0.766] * |
| attack-killer-tcp        | xgb@compact     | 0.776 [0.765, 0.787] | -0.004 [-0.006, -0.001] * |
| attack-tcp-bypass-v1     | logreg            | 0.039 [0.038, 0.040] | -0.004 [-0.005, -0.004] * |
| attack-tcp-bypass-v1     | rf                | 0.043 [0.042, 0.044] | -0.001 [-0.001, -0.000] * |
| attack-tcp-bypass-v1     | xgb               | 0.043 [0.042, 0.044] |                           |
| attack-tcp-bypass-v1     | mlp               | 0.042 [0.041, 0.043] | -0.002 [-0.002, -0.001] * |
| attack-tcp-bypass-v1     | iforest           | 0.000 [0.000, 0.000] | -0.043 [-0.044, -0.042] * |
| attack-tcp-bypass-v1     | xgb@compact     | 0.043 [0.042, 0.044] | -0.000 [-0.001, -0.000] * |
| attack-tcp-control       | logreg            | 0.678 [0.667, 0.695] | -0.081 [-0.091, -0.068] * |
| attack-tcp-control       | rf                | 0.731 [0.719, 0.743] | -0.030 [-0.035, -0.024] * |
| attack-tcp-control       | xgb               | 0.761 [0.750, 0.772] |                           |
| attack-tcp-control       | mlp               | 0.720 [0.708, 0.732] | -0.041 [-0.047, -0.036] * |
| attack-tcp-control       | iforest           | 0.015 [0.012, 0.019] | -0.746 [-0.759, -0.735] * |
| attack-tcp-control       | xgb@compact     | 0.750 [0.739, 0.761] | -0.011 [-0.015, -0.008] * |
| attack-tcp-flag-ack      | logreg            | 0.752 [0.742, 0.765] | -0.127 [-0.137, -0.115] * |
| attack-tcp-flag-ack      | rf                | 0.865 [0.856, 0.872] | -0.015 [-0.019, -0.011] * |
| attack-tcp-flag-ack      | xgb               | 0.879 [0.872, 0.886] |                           |
| attack-tcp-flag-ack      | mlp               | 0.863 [0.856, 0.870] | -0.016 [-0.020, -0.012] * |
| attack-tcp-flag-ack      | iforest           | 0.001 [0.000, 0.001] | -0.879 [-0.886, -0.872] * |
| attack-tcp-flag-ack      | xgb@compact     | 0.861 [0.853, 0.868] | -0.019 [-0.022, -0.015] * |
| attack-tcp-flag-ack-psh  | logreg            | 0.748 [0.731, 0.759] | -0.082 [-0.095, -0.072] * |
| attack-tcp-flag-ack-psh  | rf                | 0.804 [0.793, 0.814] | -0.024 [-0.029, -0.018] * |
| attack-tcp-flag-ack-psh  | xgb               | 0.828 [0.819, 0.837] |                           |
| attack-tcp-flag-ack-psh  | mlp               | 0.809 [0.798, 0.819] | -0.019 [-0.024, -0.014] * |
| attack-tcp-flag-ack-psh  | iforest           | 0.003 [0.002, 0.005] | -0.825 [-0.834, -0.815] * |
| attack-tcp-flag-ack-psh  | xgb@compact     | 0.825 [0.816, 0.835] | -0.002 [-0.005, +0.000]   |
| attack-tcp-flag-mix      | logreg            | 0.645 [0.633, 0.657] | -0.152 [-0.162, -0.142] * |
| attack-tcp-flag-mix      | rf                | 0.776 [0.766, 0.787] | -0.021 [-0.026, -0.016] * |
| attack-tcp-flag-mix      | xgb               | 0.797 [0.788, 0.807] |                           |
| attack-tcp-flag-mix      | mlp               | 0.766 [0.756, 0.777] | -0.031 [-0.037, -0.026] * |
| attack-tcp-flag-mix      | iforest           | 0.002 [0.001, 0.003] | -0.795 [-0.805, -0.786] * |
| attack-tcp-flag-mix      | xgb@compact     | 0.792 [0.783, 0.803] | -0.005 [-0.007, -0.002] * |
| attack-tcp-flag-osyn     | logreg            | 0.103 [0.067, 0.151] | -0.111 [-0.157, -0.070] * |
| attack-tcp-flag-osyn     | rf                | 0.213 [0.188, 0.238] | -0.007 [-0.018, +0.005]   |
| attack-tcp-flag-osyn     | xgb               | 0.220 [0.195, 0.244] |                           |
| attack-tcp-flag-osyn     | mlp               | 0.167 [0.146, 0.188] | -0.053 [-0.070, -0.037] * |
| attack-tcp-flag-osyn     | iforest           | 0.043 [0.031, 0.057] | -0.176 [-0.203, -0.151] * |
| attack-tcp-flag-osyn     | xgb@compact     | 0.174 [0.152, 0.198] | -0.045 [-0.059, -0.032] * |
| attack-tcp-flag-osynp    | logreg            | 0.107 [0.078, 0.206] | -0.138 [-0.187, -0.051] * |
| attack-tcp-flag-osynp    | rf                | 0.261 [0.234, 0.289] | +0.003 [-0.010, +0.016]   |
| attack-tcp-flag-osynp    | xgb               | 0.258 [0.233, 0.286] |                           |
| attack-tcp-flag-osynp    | mlp               | 0.264 [0.236, 0.292] | +0.006 [-0.015, +0.024]   |
| attack-tcp-flag-osynp    | iforest           | 0.035 [0.024, 0.048] | -0.223 [-0.252, -0.197] * |
| attack-tcp-flag-osynp    | xgb@compact     | 0.210 [0.187, 0.236] | -0.048 [-0.063, -0.034] * |
| attack-tcp-flag-rst-ack  | logreg            | 0.493 [0.460, 0.523] | -0.094 [-0.116, -0.073] * |
| attack-tcp-flag-rst-ack  | rf                | 0.406 [0.383, 0.433] | -0.179 [-0.198, -0.160] * |
| attack-tcp-flag-rst-ack  | xgb               | 0.585 [0.560, 0.610] |                           |
| attack-tcp-flag-rst-ack  | mlp               | 0.362 [0.339, 0.385] | -0.224 [-0.243, -0.206] * |
| attack-tcp-flag-rst-ack  | iforest           | 0.024 [0.016, 0.032] | -0.562 [-0.587, -0.537] * |
| attack-tcp-flag-rst-ack  | xgb@compact     | 0.590 [0.564, 0.615] | +0.005 [-0.003, +0.012]   |
| attack-tcp-flag-syn      | logreg            | 0.623 [0.612, 0.640] | -0.197 [-0.208, -0.182] * |
| attack-tcp-flag-syn      | rf                | 0.806 [0.796, 0.816] | -0.016 [-0.020, -0.011] * |
| attack-tcp-flag-syn      | xgb               | 0.822 [0.812, 0.831] |                           |
| attack-tcp-flag-syn      | mlp               | 0.800 [0.791, 0.811] | -0.021 [-0.026, -0.016] * |
| attack-tcp-flag-syn      | iforest           | 0.002 [0.001, 0.003] | -0.819 [-0.829, -0.810] * |
| attack-tcp-flag-syn      | xgb@compact     | 0.795 [0.785, 0.805] | -0.026 [-0.030, -0.022] * |
| attack-tcp-flag-syn-ack  | logreg            | 0.786 [0.777, 0.800] | -0.069 [-0.078, -0.059] * |
| attack-tcp-flag-syn-ack  | rf                | 0.839 [0.831, 0.848] | -0.017 [-0.022, -0.013] * |
| attack-tcp-flag-syn-ack  | xgb               | 0.856 [0.848, 0.864] |                           |
| attack-tcp-flag-syn-ack  | mlp               | 0.834 [0.824, 0.842] | -0.022 [-0.028, -0.018] * |
| attack-tcp-flag-syn-ack  | iforest           | 0.001 [0.000, 0.001] | -0.855 [-0.863, -0.847] * |
| attack-tcp-flag-syn-ack  | xgb@compact     | 0.851 [0.843, 0.859] | -0.005 [-0.007, -0.003] * |
| attack-tcp-flag-syn-tfo  | logreg            | 0.751 [0.737, 0.765] | -0.012 [-0.019, -0.006] * |
| attack-tcp-flag-syn-tfo  | rf                | 0.763 [0.749, 0.776] | -0.001 [-0.004, +0.002]   |
| attack-tcp-flag-syn-tfo  | xgb               | 0.764 [0.750, 0.777] |                           |
| attack-tcp-flag-syn-tfo  | mlp               | 0.753 [0.740, 0.766] | -0.011 [-0.014, -0.007] * |
| attack-tcp-flag-syn-tfo  | iforest           | 0.013 [0.010, 0.017] | -0.750 [-0.765, -0.736] * |
| attack-tcp-flag-syn-tfo  | xgb@compact     | 0.762 [0.749, 0.776] | -0.001 [-0.003, +0.000]   |
| attack-tcp-flag-syn-time | logreg            | 0.187 [0.151, 0.208] | -0.028 [-0.055, -0.008] * |
| attack-tcp-flag-syn-time | rf                | 0.210 [0.189, 0.230] | -0.000 [-0.009, +0.008]   |
| attack-tcp-flag-syn-time | xgb               | 0.211 [0.190, 0.232] |                           |
| attack-tcp-flag-syn-time | mlp               | 0.172 [0.153, 0.191] | -0.039 [-0.052, -0.026] * |
| attack-tcp-flag-syn-time | iforest           | 0.061 [0.048, 0.075] | -0.149 [-0.173, -0.124] * |
| attack-tcp-flag-syn-time | xgb@compact     | 0.208 [0.187, 0.229] | -0.003 [-0.009, +0.004]   |
| attack-tcp-igmp          | logreg            | 0.654 [0.636, 0.669] | -0.181 [-0.196, -0.166] * |
| attack-tcp-igmp          | rf                | 0.810 [0.798, 0.820] | -0.024 [-0.031, -0.018] * |
| attack-tcp-igmp          | xgb               | 0.833 [0.824, 0.844] |                           |
| attack-tcp-igmp          | mlp               | 0.787 [0.776, 0.797] | -0.047 [-0.054, -0.041] * |
| attack-tcp-igmp          | iforest           | 0.004 [0.003, 0.006] | -0.829 [-0.840, -0.820] * |
| attack-tcp-igmp          | xgb@compact     | 0.812 [0.802, 0.822] | -0.022 [-0.026, -0.018] * |
| attack-tcp-syn           | logreg            | 0.652 [0.641, 0.671] | -0.180 [-0.193, -0.165] * |
| attack-tcp-syn           | rf                | 0.812 [0.802, 0.822] | -0.022 [-0.027, -0.017] * |
| attack-tcp-syn           | xgb               | 0.834 [0.825, 0.843] |                           |
| attack-tcp-syn           | mlp               | 0.793 [0.783, 0.803] | -0.041 [-0.048, -0.035] * |
| attack-tcp-syn           | iforest           | 0.002 [0.001, 0.003] | -0.832 [-0.841, -0.823] * |
| attack-tcp-syn           | xgb@compact     | 0.803 [0.793, 0.814] | -0.031 [-0.035, -0.026] * |
| attack-tcp-valid-syn     | logreg            | 0.809 [0.800, 0.819] | -0.056 [-0.063, -0.049] * |
| attack-tcp-valid-syn     | rf                | 0.843 [0.835, 0.853] | -0.022 [-0.027, -0.017] * |
| attack-tcp-valid-syn     | xgb               | 0.865 [0.857, 0.874] |                           |
| attack-tcp-valid-syn     | mlp               | 0.842 [0.833, 0.852] | -0.023 [-0.029, -0.018] * |
| attack-tcp-valid-syn     | iforest           | 0.001 [0.001, 0.002] | -0.864 [-0.873, -0.855] * |
| attack-tcp-valid-syn     | xgb@compact     | 0.861 [0.853, 0.871] | -0.003 [-0.006, -0.001] * |

### scenario: average over held-out groups

| model             | mean TPR@0.01 [95% CI]   | Δ vs xgb                  |
|:------------------|:-------------------------|:--------------------------|
| logreg            | 0.556 [0.551, 0.564]     | -0.099 [-0.105, -0.091] * |
| rf                | 0.630 [0.626, 0.634]     | -0.025 [-0.027, -0.023] * |
| xgb               | 0.655 [0.652, 0.659]     |                           |
| mlp               | 0.618 [0.614, 0.621]     | -0.037 [-0.040, -0.035] * |
| iforest           | 0.014 [0.012, 0.015]     | -0.642 [-0.645, -0.638] * |
| xgb@compact     | 0.642 [0.638, 0.645]     | -0.013 [-0.015, -0.012] * |

## 3. Detection per scenario

Inside each family fold, the detection rate (TPR@0.01, mean over seeds) of each held-out scenario. `fam / scen` puts it next to the same scenario's own scenario-holdout result, where its siblings stay in training. A pooled family number hides small scenarios.

|:---------|:-------------------------|-------:|:--------------|:--------------|:--------------|:--------------|:--------------|:----------------|:--------------------|:--------------------|:-----------------|:-----------------|:-----------------|:-----------------|:--------------------|:--------------------|:----------------|:----------------|
| ack_rst  | attack-tcp-flag-ack      |  10683 | 0.747 / 0.752 | 0.867 / 0.865 | 0.881 / 0.879 | 0.845 / 0.863 | 0.001 / 0.001 | 0.825 / 0.820   | 0.760 / 0.760       | 0.803 / –           | 0.811 / 0.813    | 0.797 / –        | 0.823 / 0.823    | 0.824 / –        | 0.877 / 0.878       | 0.877 / –           | 0.836 / 0.835   | 0.865 / 0.861   |
| ack_rst  | attack-tcp-flag-ack-psh  |   7482 | 0.715 / 0.748 | 0.804 / 0.804 | 0.828 / 0.828 | 0.795 / 0.809 | 0.003 / 0.003 | 0.788 / 0.803   | 0.703 / 0.719       | 0.769 / –           | 0.756 / 0.796    | 0.779 / –        | 0.763 / 0.785    | 0.778 / –        | 0.819 / 0.824       | 0.820 / –           | 0.814 / 0.816   | 0.823 / 0.825   |
| ack_rst  | attack-tcp-flag-mix      |   7416 | 0.634 / 0.645 | 0.780 / 0.776 | 0.802 / 0.797 | 0.763 / 0.766 | 0.002 / 0.002 | 0.761 / 0.766   | 0.607 / 0.614       | 0.673 / –           | 0.663 / 0.743    | 0.724 / –        | 0.688 / 0.712    | 0.728 / –        | 0.793 / 0.793       | 0.790 / –           | 0.782 / 0.781   | 0.790 / 0.792   |
| ack_rst  | attack-tcp-flag-rst-ack  |   1445 | 0.472 / 0.493 | 0.320 / 0.406 | 0.540 / 0.585 | 0.392 / 0.362 | 0.024 / 0.024 | 0.310 / 0.400   | 0.394 / 0.407       | 0.573 / –           | 0.320 / 0.413    | 0.326 / –        | 0.323 / 0.365    | 0.357 / –        | 0.349 / 0.479       | 0.369 / –           | 0.603 / 0.609   | 0.592 / 0.590   |
| bypass   | attack-tcp-bypass-v1     | 138368 | 0.039 / 0.039 | 0.042 / 0.043 | 0.043 / 0.043 | 0.042 / 0.042 | 0.000 / 0.000 | 0.041 / 0.041   | 0.039 / 0.039       | 0.041 / –           | 0.040 / 0.041    | 0.041 / –        | 0.041 / 0.041    | 0.042 / –        | 0.043 / 0.043       | 0.043 / –           | 0.042 / 0.042   | 0.043 / 0.043   |
| misc     | attack-killall-v2        |   6033 | 0.702 / 0.711 | 0.761 / 0.773 | 0.796 / 0.799 | 0.757 / 0.771 | 0.017 / 0.019 | 0.742 / 0.760   | 0.697 / 0.701       | 0.744 / 0.754       | 0.743 / 0.762    | 0.759 / 0.760    | 0.755 / 0.760    | 0.760 / 0.767    | 0.793 / 0.796       | 0.787 / –           | 0.775 / 0.783   | 0.789 / 0.792   |
| misc     | attack-killer-tcp        |   6254 | 0.702 / 0.706 | 0.755 / 0.752 | 0.783 / 0.780 | 0.755 / 0.758 | 0.002 / 0.002 | 0.751 / 0.759   | 0.710 / 0.710       | 0.745 / 0.745       | 0.755 / 0.757    | 0.765 / 0.751    | 0.759 / 0.757    | 0.761 / –        | 0.780 / 0.779       | 0.778 / –           | 0.766 / 0.764   | 0.779 / 0.776   |
| misc     | attack-tcp-control       |   5744 | 0.663 / 0.678 | 0.725 / 0.731 | 0.760 / 0.761 | 0.707 / 0.720 | 0.016 / 0.015 | 0.698 / 0.718   | 0.637 / 0.638       | 0.700 / –           | 0.681 / 0.696    | 0.712 / –        | 0.700 / 0.709    | 0.715 / –        | 0.748 / 0.750       | 0.745 / –           | 0.738 / 0.742   | 0.749 / 0.750   |
| misc     | attack-tcp-igmp          |   7251 | 0.660 / 0.654 | 0.813 / 0.810 | 0.837 / 0.833 | 0.804 / 0.787 | 0.004 / 0.004 | 0.769 / –       | 0.699 / 0.690       | 0.737 / –           | 0.747 / 0.745    | 0.760 / –        | 0.764 / 0.760    | 0.771 / –        | 0.834 / 0.831       | 0.831 / –           | 0.788 / 0.783   | 0.820 / 0.812   |
| syn      | attack-tcp-flag-osyn     |    867 | 0.120 / 0.103 | 0.172 / 0.213 | 0.153 / 0.220 | 0.091 / 0.167 | 0.045 / 0.043 | 0.083 / 0.180   | 0.086 / 0.086       | 0.120 / –           | 0.089 / 0.139    | 0.083 / –        | 0.117 / 0.151    | 0.124 / –        | 0.125 / 0.205       | 0.138 / –           | 0.138 / 0.175   | 0.134 / 0.174   |
| syn      | attack-tcp-flag-osynp    |    890 | 0.158 / 0.107 | 0.185 / 0.261 | 0.127 / 0.258 | 0.104 / 0.264 | 0.037 / 0.035 | 0.048 / 0.151   | 0.082 / 0.102       | 0.098 / –           | 0.090 / 0.146    | 0.051 / –        | 0.105 / 0.180    | 0.096 / –        | 0.093 / 0.237       | 0.110 / –           | 0.119 / 0.197   | 0.101 / 0.210   |
| syn      | attack-tcp-flag-syn      |   7845 | 0.641 / 0.623 | 0.803 / 0.806 | 0.828 / 0.822 | 0.801 / 0.800 | 0.003 / 0.002 | 0.753 / 0.748   | 0.668 / 0.651       | 0.715 / –           | 0.739 / 0.730    | 0.712 / –        | 0.736 / 0.735    | 0.741 / –        | 0.826 / 0.819       | 0.826 / –           | 0.766 / 0.766   | 0.801 / 0.795   |
| syn      | attack-tcp-flag-syn-ack  |   8204 | 0.801 / 0.786 | 0.837 / 0.839 | 0.858 / 0.856 | 0.837 / 0.834 | 0.001 / 0.001 | 0.841 / 0.829   | 0.780 / 0.771       | 0.828 / –           | 0.835 / 0.818    | 0.843 / –        | 0.838 / 0.836    | 0.842 / –        | 0.856 / 0.852       | 0.855 / –           | 0.843 / 0.843   | 0.855 / 0.851   |
| syn      | attack-tcp-flag-syn-tfo  |   3631 | 0.749 / 0.751 | 0.754 / 0.763 | 0.756 / 0.764 | 0.746 / 0.753 | 0.014 / 0.013 | 0.742 / –       | 0.741 / 0.739       | 0.746 / –           | 0.742 / 0.750    | 0.741 / –        | 0.746 / 0.753    | 0.750 / –        | 0.753 / 0.761       | 0.755 / –           | 0.756 / 0.761   | 0.755 / 0.762   |
| syn      | attack-tcp-flag-syn-time |   1360 | 0.159 / 0.187 | 0.170 / 0.210 | 0.178 / 0.211 | 0.138 / 0.172 | 0.068 / 0.061 | 0.133 / –       | 0.129 / 0.115       | 0.156 / –           | 0.138 / 0.148    | 0.137 / –        | 0.157 / 0.172    | 0.161 / –        | 0.176 / 0.209       | 0.175 / –           | 0.172 / 0.210   | 0.174 / 0.208   |
| syn      | attack-tcp-syn           |   6953 | 0.663 / 0.652 | 0.810 / 0.812 | 0.841 / 0.834 | 0.816 / 0.793 | 0.002 / 0.002 | 0.770 / –       | 0.706 / 0.701       | 0.734 / –           | 0.755 / 0.752    | 0.734 / –        | 0.762 / 0.761    | 0.766 / –        | 0.841 / 0.834       | 0.839 / –           | 0.778 / 0.778   | 0.811 / 0.803   |
| syn      | attack-tcp-valid-syn     |   8043 | 0.813 / 0.809 | 0.848 / 0.843 | 0.872 / 0.865 | 0.853 / 0.842 | 0.002 / 0.001 | 0.856 / –       | 0.815 / 0.809       | 0.840 / –           | 0.846 / 0.837    | 0.859 / –        | 0.851 / 0.843    | 0.855 / –        | 0.872 / 0.863       | 0.870 / –           | 0.853 / 0.850   | 0.869 / 0.861   |

### False-positive rate per benign activity (random split, threshold at FPR 0.01)

|:---------------------------|------:|---------:|-------:|-------:|-------:|----------:|----------------:|--------------------:|--------------------:|-----------------:|-----------------:|-----------------:|-----------------:|--------------------:|--------------------:|----------------:|----------------:|
| benign                     | 60457 |   0.0055 | 0.0072 | 0.0037 | 0.0055 |    0.0017 |          0.0049 |              0.0049 |              0.0041 |           0.0043 |           0.0039 |           0.0042 |           0.0043 |              0.0038 |              0.0039 |          0.0045 |          0.0036 |
| benign-email-receive       |   279 |   0.0143 | 0.0096 | 0.0072 | 0.0108 |    0.19   |          0.0072 |              0.0143 |              0.0036 |           0.0072 |           0.0084 |           0.0108 |           0.0119 |              0.0096 |              0.0131 |          0.0096 |          0.0084 |
| benign-email-send          |   387 |   0.0026 | 0.0078 | 0.0078 | 0.006  |    0.1654 |          0.0052 |              0.0026 |              0.0052 |           0.0052 |           0.0052 |           0.0078 |           0.0078 |              0.0078 |              0.0078 |          0.0078 |          0.0078 |
| benign-ftp                 |    96 |   0.0104 | 0.0248 | 0.0348 | 0.0281 |    0.1667 |          0.0224 |              0.0213 |              0.0209 |           0.0254 |           0.0153 |           0.0251 |           0.0277 |              0.0348 |              0.0343 |          0.0256 |          0.0333 |
| benign-ssh                 |   597 |   0.0324 | 0.0282 | 0.0279 | 0.0264 |    0.0374 |          0.0276 |              0.0337 |              0.0352 |           0.0307 |           0.0286 |           0.0266 |           0.0273 |              0.028  |              0.0283 |          0.0313 |          0.0261 |
| benign-systemic            |  9615 |   0.0358 | 0.0069 | 0.0112 | 0.0175 |    0.0204 |          0.0291 |              0.0469 |              0.0294 |           0.0292 |           0.0415 |           0.026  |           0.0248 |              0.011  |              0.0108 |          0.0227 |          0.015  |
| benign-telnet              |   954 |   0.0398 | 0.03   | 0.0136 | 0.0307 |    0      |          0.0157 |              0.014  |              0.0178 |           0.0122 |           0.0133 |           0.0126 |           0.0147 |              0.0136 |              0.0175 |          0.0182 |          0.0129 |
| benign-web_browsing_http-s | 10254 |   0.0065 | 0.0262 | 0.0418 | 0.0255 |    0.0294 |          0.0221 |              0.0078 |              0.0244 |           0.0265 |           0.017  |           0.0271 |           0.0311 |              0.0416 |              0.0412 |          0.0276 |          0.0393 |

## 4. Single-feature separability (shortcut check)

For each holdout fold, the AUROC of every feature *on its own* for held-out attack flows vs. test benign flows (`AUC unseen`), and for known attack vs. benign flows in training (`AUC train`, same feature). 0.5 = no signal, > 0.5 = attacks have larger values. One feature near 0 or 1 is a shortcut candidate. If `AUC train` points the same way, a model can learn that direction from other attacks. Up to 50,000 flows per group.

| protocol   | fold                     |   features with AUC ≥ 0.95 or ≤ 0.05 | best feature                     |   AUC unseen |   AUC train | same direction   |
|:-----------|:-------------------------|-------------------------------------:|:---------------------------------|-------------:|------------:|:-----------------|
| family     | ack_rst                  |                                    0 | min_bwd_packets_delta_time       |        0.841 |       0.552 | yes              |
| family     | bypass                   |                                   10 | max_header_bytes                 |        0.974 |       0.678 | yes              |
| family     | misc                     |                                    0 | mode_bwd_packets_delta_time      |        0.824 |       0.558 | yes              |
| family     | syn                      |                                    0 | mode_bwd_packets_delta_time      |        0.819 |       0.539 | yes              |
| scenario   | attack-killall-v2        |                                    0 | median_packets_delta_len         |        0.843 |       0.697 | yes              |
| scenario   | attack-killer-tcp        |                                    0 | median_bwd_packets_delta_len     |        0.842 |       0.621 | yes              |
| scenario   | attack-tcp-bypass-v1     |                                   10 | max_header_bytes                 |        0.975 |       0.677 | yes              |
| scenario   | attack-tcp-control       |                                    0 | bwd_packets_iat_mode             |        0.822 |       0.608 | yes              |
| scenario   | attack-tcp-flag-ack      |                                    0 | min_bwd_packets_delta_time       |        0.868 |       0.573 | yes              |
| scenario   | attack-tcp-flag-ack-psh  |                                    0 | min_bwd_packets_delta_time       |        0.843 |       0.579 | yes              |
| scenario   | attack-tcp-flag-mix      |                                    0 | min_bwd_packets_delta_time       |        0.83  |       0.58  | yes              |
| scenario   | attack-tcp-flag-osyn     |                                    0 | cov_packets_delta_len            |        0.607 |       0.566 | yes              |
| scenario   | attack-tcp-flag-osynp    |                                    0 | cov_fwd_header_bytes_delta_len   |        0.607 |       0.572 | yes              |
| scenario   | attack-tcp-flag-rst-ack  |                                    0 | cov_bwd_packets_delta_len        |        0.261 |       0.531 | NO               |
| scenario   | attack-tcp-flag-syn      |                                    0 | min_bwd_packets_delta_time       |        0.832 |       0.579 | yes              |
| scenario   | attack-tcp-flag-syn-ack  |                                    0 | bwd_packets_iat_mode             |        0.864 |       0.604 | yes              |
| scenario   | attack-tcp-flag-syn-tfo  |                                    0 | fwd_fin_flag_percentage_in_total |        0.859 |       0.485 | NO               |
| scenario   | attack-tcp-flag-syn-time |                                    0 | down_up_rate                     |        0.597 |       0.409 | NO               |
| scenario   | attack-tcp-igmp          |                                    0 | mode_bwd_packets_delta_time      |        0.836 |       0.579 | yes              |
| scenario   | attack-tcp-syn           |                                    0 | min_bwd_packets_delta_time       |        0.846 |       0.577 | yes              |
| scenario   | attack-tcp-valid-syn     |                                    0 | bwd_packets_iat_mode             |        0.873 |       0.603 | yes              |

## 5. Deep dive: folds where trees and linear/MLP models disagree

For each fold: (a) a depth-3 decision tree trained on the fold's training data (benign vs. known attacks), its rules and what it detects; (b) for the 5 strongest single features, where the held-out flows sit relative to training. `% unseen outside known-attack range` counts held-out flows below the 0.1th or above the 99.9th percentile of known-attack training flows: high values mean the model must extrapolate. Trees extrapolate as a constant past their last split, linear models and MLPs keep the learned slope.

_(no fold meets the disagreement criterion)_

## 6. Score distributions

Seed-0 scores by group. `% flagged` is the share flagged at the operating point that gives FPR 0.01 (the detection threshold); `% > benign p50` is the share above the median benign score. An anomaly detector with decent AUROC but near-zero detection has attacks that are unusual on average but less unusual than the benign tail.

| fold           | model   | group         |      n | p1 / p50 / p90 / p99                  |   % flagged |   % > benign p50 |
|:---------------|:--------|:--------------|-------:|:--------------------------------------|------------:|-----------------:|
| random/all     | iforest | val benign    |  41321 | 0.3502 / 0.3797 / 0.4807 / 0.5871     |         1   |             46.2 |
| random/all     | iforest | test benign   |  82639 | 0.3502 / 0.3797 / 0.4807 / 0.5837     |         0.9 |             46.7 |
| random/all     | iforest | known attack  |  45695 | 0.3575 / 0.4185 / 0.465 / 0.5037      |         0.3 |             91.3 |
| random/all     | xgb     | val benign    |  41321 | 2.962e-05 / 0.02244 / 0.3228 / 0.646  |         1   |             48.2 |
| random/all     | xgb     | test benign   |  82639 | 2.829e-05 / 0.02244 / 0.3228 / 0.646  |         1   |             47.9 |
| random/all     | xgb     | known attack  |  45695 | 0.1082 / 0.9995 / 1 / 1               |        91.7 |             99.9 |
| family/ack_rst | iforest | val benign    |  33056 | 0.3544 / 0.3832 / 0.4793 / 0.5897     |         1   |             47.4 |
| family/ack_rst | iforest | test benign   |  82639 | 0.3544 / 0.3832 / 0.4785 / 0.5904     |         1   |             47.1 |
| family/ack_rst | iforest | known attack  |  40289 | 0.3615 / 0.4177 / 0.4642 / 0.5045     |         0.2 |             92.6 |
| family/ack_rst | iforest | unseen attack |  27026 | 0.3544 / 0.4604 / 0.5023 / 0.5282     |         0.3 |             81.3 |
| family/ack_rst | xgb     | val benign    |  33056 | 2.738e-05 / 0.02054 / 0.234 / 0.6159  |         1   |             48.3 |
| family/ack_rst | xgb     | test benign   |  82639 | 2.717e-05 / 0.02054 / 0.234 / 0.6159  |         1   |             48.4 |
| family/ack_rst | xgb     | known attack  |  40289 | 0.1028 / 0.9995 / 0.9999 / 1          |        93.2 |             99.9 |
| family/ack_rst | xgb     | unseen attack |  27026 | 0.09535 / 0.9998 / 1 / 1              |        82.2 |             99.8 |
| family/bypass  | iforest | val benign    |  33056 | 0.3556 / 0.3841 / 0.485 / 0.5961      |         1   |             48.3 |
| family/bypass  | iforest | test benign   |  82639 | 0.3556 / 0.3841 / 0.4849 / 0.5934     |         0.9 |             47.9 |
| family/bypass  | iforest | known attack  |  18021 | 0.3556 / 0.4555 / 0.5163 / 0.5701     |         0.6 |             79.4 |
| family/bypass  | iforest | unseen attack | 138368 | 0.3737 / 0.4252 / 0.4252 / 0.5136     |         0   |             98.9 |
| family/bypass  | xgb     | val benign    |  33056 | 2.696e-05 / 0.03464 / 0.4411 / 0.7506 |         1   |             49.4 |
| family/bypass  | xgb     | test benign   |  82639 | 2.736e-05 / 0.03464 / 0.4411 / 0.7506 |         1   |             49.6 |
| family/bypass  | xgb     | known attack  |  18021 | 0.0948 / 0.9999 / 1 / 1               |        81   |             99.7 |
| family/bypass  | xgb     | unseen attack | 138368 | 0.49 / 0.49 / 0.49 / 1                |         4.3 |            100   |
| family/misc    | iforest | val benign    |  33056 | 0.3506 / 0.3852 / 0.4802 / 0.5877     |         1   |             46   |
| family/misc    | iforest | test benign   |  82639 | 0.3506 / 0.3852 / 0.48 / 0.5876       |         1   |             45.7 |
| family/misc    | iforest | known attack  |  40638 | 0.3598 / 0.4174 / 0.466 / 0.5011      |         0.2 |             92.9 |
| family/misc    | iforest | unseen attack |  25282 | 0.3506 / 0.4592 / 0.5005 / 0.5843     |         0.9 |             78.4 |
| family/misc    | xgb     | val benign    |  33056 | 2.337e-05 / 0.02021 / 0.3002 / 0.5933 |         1   |             47.7 |
| family/misc    | xgb     | test benign   |  82639 | 2.337e-05 / 0.02021 / 0.3002 / 0.5933 |         1   |             47.7 |
| family/misc    | xgb     | known attack  |  40638 | 0.09968 / 0.9996 / 0.9999 / 1         |        93.3 |             99.9 |
| family/misc    | xgb     | unseen attack |  25282 | 0.02704 / 0.9998 / 1 / 1              |        79.7 |             99.3 |
| family/syn     | iforest | val benign    |  33056 | 0.3536 / 0.3823 / 0.4748 / 0.5882     |         1   |             47.1 |
| family/syn     | iforest | test benign   |  82639 | 0.3536 / 0.3823 / 0.4756 / 0.5918     |         1.1 |             47.1 |
| family/syn     | iforest | known attack  |  38136 | 0.3601 / 0.4129 / 0.4663 / 0.5044     |         0.2 |             93.6 |
| family/syn     | iforest | unseen attack |  37793 | 0.3536 / 0.4622 / 0.5035 / 0.5622     |         0.7 |             79.1 |
| family/syn     | xgb     | val benign    |  33056 | 2.563e-05 / 0.01453 / 0.279 / 0.5968  |         1   |             50   |
| family/syn     | xgb     | test benign   |  82639 | 2.63e-05 / 0.01255 / 0.2716 / 0.5968  |         1   |             49.6 |
| family/syn     | xgb     | known attack  |  38136 | 0.1224 / 0.9997 / 0.9999 / 1          |        94.3 |             99.9 |
| family/syn     | xgb     | unseen attack |  37793 | 0.01427 / 0.9998 / 1 / 1              |        78.6 |             99   |

## Score files left out

Their test indices differ from the current split files (prompting runs score a sample of the test flows; others predate the current splits). Their JSON results are unaffected.

