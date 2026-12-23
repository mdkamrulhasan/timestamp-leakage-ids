# our stock re-extraction vs. the released BCCC flows

Window (Toronto local): 2017-07-07 07:59:50.315195 .. 2017-07-07 08:18:53.430772; match rates leave out flows starting in the last 300 s.

| | ours | release |
|---|---:|---:|
| flows in window | 11,191 | 11,191 |
| flows before the edge | 7,702 | 7,702 |
| matched (5-tuple + start time) | 100.0% | 100.0% |

Matched flows: packet counts equal in 99.0%, all 15 shared IAT columns equal in 99.0%.

Release flows before the edge, by protocol (matched by us / not matched):

| protocol | matched | not matched | not matched with epoch IAT | not matched with a 1-packet direction |
|---|---:|---:|---:|---:|
| TCP | 3,471 | 0 | 0 | 0 |
| UDP | 4,231 | 0 | 0 | 0 |

Unmatched TCP flows: 0, of which 0 have a 5-tuple we also produced (start time differs). Duplicate keys dropped: release 2, ours 2.

Matched flows by release label (epoch IAT in our stock output vs. in the release):

| label | flows | ours | release |
|---|---:|---:|---:|
| Benign | 7,702 | 33.1% | 33.1% |

One-packet flows (ours): 2,191 = 19.6% of flows; by flag: ACK only 69.7%, RST 28.9%, FIN 1.4%.

One-packet flows (release): 2,191 = 19.6% of flows; by flag: ACK only 69.7%, RST 28.9%, FIN 1.4%.
