# Leaky vs. fixed IAT features (TPR % at 1.0% benign FPR, mean of seeds)

## CIC-IDS2017 (bccc-cic-ids2017)

Flows: 2,438,052 (651,813 attack); later-capture cut 2017-07-07 00:00:00; held out: {'port_scan': 161323, 'ddos_loit': 95733, 'botnet_ares': 5508}

Largest-gap fold: **ddos** (+96.0 points, trees); all folds: botnet +0.6, bruteforce -3.5, ddos +96.0, dos +21.9, portscan +95.8, web +43.8

| Model | Random leaky | Random fixed | Unseen family leaky | Unseen family fixed | Fold: ddos leaky | Fold: ddos fixed | Later capture leaky | Later capture fixed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| LR | 75.3 | 77.8 | 32.2 | 29.4 | 78.9 | 11.8 | 6.9 | 3.0 |
| RF | 100.0 | 83.0 | 59.8 | 19.9 | 99.4 | 0.0 | 36.6 | 0.0 |
| XGBoost | 100.0 | 83.5 | 58.6 | 13.7 | 92.6 | 0.0 | 33.0 | 0.0 |
| MLP | 78.9 | 82.0 | 37.9 | 36.2 | 56.1 | 50.8 | 6.1 | 14.5 |

Per family fold (leaky / fixed):

| Model | botnet | bruteforce | ddos | dos | portscan | web |
|---|---:|---:|---:|---:|---:|---:|
| LR | 73.8 / 70.9 | 16.5 / 17.3 | 78.9 / 11.8 | 19.2 / 25.3 | 4.8 / 51.1 | 0.0 / 0.1 |
| RF | 71.5 / 70.6 | 0.7 / 6.4 | 99.4 / 0.0 | 46.2 / 42.5 | 98.4 / 0.1 | 42.5 / 0.0 |
| XGBoost | 69.8 / 69.5 | 1.5 / 2.9 | 92.6 / 0.0 | 45.5 / 5.5 | 93.6 / 0.4 | 48.6 / 3.6 |
| MLP | 70.7 / 70.7 | 3.3 / 2.5 | 56.1 / 50.8 | 20.8 / 18.0 | 76.4 / 75.1 | 0.0 / 0.0 |

## IoT-Bot-2024 (bccc-aposemat-iot-bot-2024)

Flows: 2,405,496 (1,179,317 attack); later-capture cut 2019-03-01 00:00:00; held out: {'mirai': 222062}

Largest-gap fold: **mirai** (+9.3 points, trees); all folds: gafgyt +0.0, mirai +9.3

| Model | Random leaky | Random fixed | Unseen family leaky | Unseen family fixed | Fold: mirai leaky | Fold: mirai fixed | Later capture leaky | Later capture fixed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| LR | 61.1 | 61.1 | 54.8 | 54.4 | 9.6 | 8.9 | 100.0 | 100.0 |
| RF | 100.0 | 100.0 | 65.1 | 55.8 | 30.3 | 11.6 | 100.0 | 100.0 |
| XGBoost | 100.0 | 100.0 | 61.0 | 61.1 | 22.0 | 22.2 | 100.0 | 100.0 |
| MLP | 66.4 | 68.9 | 54.6 | 55.5 | 9.3 | 11.0 | 100.0 | 100.0 |

Per family fold (leaky / fixed):

| Model | gafgyt | mirai |
|---|---:|---:|
| LR | 100.0 / 100.0 | 9.6 / 8.9 |
| RF | 100.0 / 100.0 | 30.3 / 11.6 |
| XGBoost | 100.0 / 100.0 | 22.0 / 22.2 |
| MLP | 100.0 / 100.0 | 9.3 / 11.0 |

## cPacket-IDS-2026 (bccc-cpacket-ids-2026)

Flows: 2,051,039 (51,039 attack); later-capture cut 2025-09-30 01:41:54.914556416; held out: {'slowloris-type-3': 4299, 'slowloris-type-2': 3976, 'slowloris (slow headers) - slowhttptest': 3567, 'slowloris-type-4': 918}

Largest-gap fold: **slowhttptest** (-89.4 points, trees); all folds: hping3 -78.5, mhddos -74.7, slowhttptest -89.4, slowloris -60.9

| Model | Random leaky | Random fixed | Unseen family leaky | Unseen family fixed | Fold: slowhttptest leaky | Fold: slowhttptest fixed | Later capture leaky | Later capture fixed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| LR | 93.9 | 94.0 | 90.7 | 90.9 | 97.6 | 97.7 | 98.1 | 98.2 |
| RF | 98.6 | 96.6 | 11.8 | 93.4 | 7.0 | 98.1 | 4.3 | 99.1 |
| XGBoost | 98.7 | 97.0 | 23.6 | 93.7 | 10.5 | 98.2 | 8.1 | 99.2 |
| MLP | 96.3 | 96.2 | 91.8 | 92.0 | 98.0 | 98.0 | 98.7 | 98.7 |

Per family fold (leaky / fixed):

| Model | hping3 | mhddos | slowhttptest | slowloris |
|---|---:|---:|---:|---:|
| LR | 74.9 / 74.9 | 92.5 / 92.9 | 97.6 / 97.7 | 97.9 / 97.9 |
| RF | 0.1 / 80.2 | 36.9 / 96.3 | 7.0 / 98.1 | 3.2 / 99.0 |
| XGBoost | 3.8 / 80.6 | 7.0 / 97.0 | 10.5 / 98.2 | 73.0 / 99.1 |
| MLP | 74.9 / 75.0 | 95.6 / 96.5 | 98.0 / 98.0 | 98.5 / 98.5 |
