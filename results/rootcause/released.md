# root cause: epoch values in NTLFlowLyzer IAT features vs. single-packet directions

| run | flows | flows with epoch IAT | on diagonal | flows with a 1-packet direction | flow-level agreement | clock offset (h) |
|---|---:|---:|---:|---:|---:|---|
| bccc-cic-ids2017 | 122,088 | 38.50% | 38.50% | 38.50% | 100.00% | 4.0 |
| bccc-cpacket-cloud-ddos-2024 | 34,874 | 65.44% | 65.44% | 65.44% | 100.00% | 5.0 |
| bccc-cpacket-ids-2026 | 8,049,145 | 67.75% | 67.75% | 67.75% | 100.00% | 4.0 |
| bccc-aposemat-iot-bot-2024 | 5,299,836 | 74.54% | 74.54% | 74.54% | 100.00% | 5.0 |

Per column group (epoch value in any IAT column of the group vs. that direction's packet count == 1):

| run | group | 1 pkt & epoch | 1 pkt, no epoch | >1 pkt & epoch | >1 pkt, no epoch | agreement | statistics carrying it |
|---|---|---:|---:|---:|---:|---:|---|
| bccc-cic-ids2017 | total | 27,229 | 0 | 0 | 94,859 | 100.00% | max, mean, min, total |
| bccc-cic-ids2017 | fwd | 37,814 | 0 | 0 | 84,274 | 100.00% | max, mean, min, total |
| bccc-cic-ids2017 | bwd | 27,579 | 0 | 0 | 94,509 | 100.00% | max, mean, min, total |
| bccc-cpacket-cloud-ddos-2024 | total | 16,457 | 0 | 0 | 18,417 | 100.00% | max, mean, median, min, mode, total |
| bccc-cpacket-cloud-ddos-2024 | fwd | 19,784 | 0 | 0 | 15,090 | 100.00% | max, mean, median, min, mode, total |
| bccc-cpacket-cloud-ddos-2024 | bwd | 7,105 | 0 | 0 | 27,769 | 100.00% | max, mean, median, min, mode, total |
| bccc-cpacket-ids-2026 | total | 3,420,325 | 0 | 0 | 4,628,820 | 100.00% | max, mean, median, min, mode, total |
| bccc-cpacket-ids-2026 | fwd | 3,632,442 | 0 | 0 | 4,416,703 | 100.00% | max, mean, median, min, mode, total |
| bccc-cpacket-ids-2026 | bwd | 2,357,846 | 0 | 0 | 5,691,299 | 100.00% | max, mean, median, min, mode, total |
| bccc-aposemat-iot-bot-2024 | total | 3,949,415 | 43 | 0 | 1,350,378 | 100.00% | max, mean, median, min, mode, total |
| bccc-aposemat-iot-bot-2024 | fwd | 3,949,914 | 40 | 0 | 1,349,882 | 100.00% | max, mean, median, min, mode, total |
| bccc-aposemat-iot-bot-2024 | bwd | 994 | 141 | 0 | 5,298,701 | 100.00% | - |
