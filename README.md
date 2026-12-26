# Timestamp Leakage in Flow-Based Intrusion Detection Datasets

Code and aggregate results for the paper [*Timestamp Leakage in Flow-Based Intrusion Detection Datasets: Root Cause,
Prevalence, and Impact*](https://arxiv.org/abs/2612.39747) (Kamrul Hasan, Grand Valley State University, 2026). If you
use the code or the results, please [cite the paper](#citation).

The NTLFlowLyzer flow meter writes a packet's absolute capture time into its inter-arrival-time (IAT) features when a
flow direction holds a single packet. In datasets whose attacks were captured in their own time windows, capture time is
close to the label. This repository contains:

- **a leak checker** for any flow CSV, with one test for each of five channels through which capture time reaches features;
- **a small patch** for NTLFlowLyzer that removes the fault (`third_party/ntlflowlyzer/`);
- **the scripts** behind every experiment, and **the results** behind the tables and figures (`results/`).

No dataset rows are included. Get the datasets from their publishers.

## Check your own dataset

```bash
python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt
python scripts/leak_audit.py inspect /path/to/flows.csv     # which label and time columns are detected
python scripts/leak_audit.py run /path/to/flows.csv         # all checks, on a random 5% of the rows
```

For small files, add `--sample-frac 1.0`. If a column is detected wrongly, pass `--label-col` or `--time-col`. The report
is written to `results/tables/audit-<name>.md`.

| Channel | What the checker tests |
|---|---|
| T1 explicit | time columns, including those that the usual `timestamp\|date` name filter misses |
| T2 sentinel | feature values that equal the flow's own capture time |
| T3 monotone | features that grow with capture time; how well all features predict capture time |
| T4 schedule | whether benign flows inside attack windows differ from benign flows outside them |
| T5 split | random split against a time-blocked split |
| Time oracle | how well capture time alone predicts the label |

## Reproduce the paper

See [REPRODUCE.md](REPRODUCE.md) for the commands behind each table and figure. The tables can be rebuilt from the
committed results without any dataset.

## Tests

```bash
python -m pytest tests -q      # synthetic data only, a few minutes on a CPU
```

## Citation

```bibtex
@misc{hasan2026timestamp,
  title         = {Timestamp Leakage in Flow-Based Intrusion Detection Datasets: Root Cause, Prevalence, and Impact},
  author        = {Hasan, Kamrul},
  year          = {2026},
  eprint        = {2612.39747},
  archivePrefix = {arXiv},
  primaryClass  = {cs.CR},
  doi           = {10.48550/arXiv.2612.39747},
  url           = {https://arxiv.org/abs/2612.39747}
}
```

## Licence

MIT (`LICENSE`), except the patches in `third_party/ntlflowlyzer/`, which follow NTLFlowLyzer's GPL-3.0 licence.
