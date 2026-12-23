# our stock re-extraction vs. the released BCCC flows

Window (Toronto local): 2017-07-07 07:59:50.315195 .. 2017-07-07 16:02:41.005391; match rates leave out flows starting in the last 300 s.

| | ours | release |
|---|---:|---:|
| flows in window | 450,811 | 626,666 |
| flows before the edge | 448,742 | 623,186 |
| matched (5-tuple + start time) | 100.0% | 72.0% |

Matched flows: packet counts equal in 100.0%, all 15 shared IAT columns equal in 100.0%.

Release flows before the edge, by protocol (matched by us / not matched):

| protocol | matched | not matched | not matched with epoch IAT | not matched with a 1-packet direction |
|---|---:|---:|---:|---:|
| TCP | 448,709 | 0 | 0 | 0 |
| UDP | 0 | 174,477 | 34,566 | 34,566 |

Unmatched TCP flows: 0, of which 0 have a 5-tuple we also produced (start time differs). Duplicate keys dropped: release 138, ours 138.

Matched flows by release label (epoch IAT in our stock output vs. in the release):

| label | flows | ours | release |
|---|---:|---:|---:|
| Benign | 186,427 | 50.1% | 50.1% |
| Port_Scan | 161,055 | 99.9% | 99.9% |
| DDoS_LOIT | 95,733 | 0.1% | 0.1% |
| Botnet_ARES | 5,494 | 84.0% | 84.0% |

One-packet flows (ours): 80,528 = 17.9% of flows; by flag: ACK only 70.7%, RST 26.5%, FIN 1.6%, SYN 1.2%.

One-packet flows (release): 80,802 = 12.9% of flows; by flag: ACK only 70.5%, RST 26.4%, FIN 1.6%, SYN 1.2%, other 0.4%.
