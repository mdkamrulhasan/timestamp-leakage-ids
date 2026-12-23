# Reproducing the paper

The experiments ran on a Slurm cluster. The job scripts are in `scripts/slurm/`; every job calls a Python script that also
runs on its own. Partition, GPU and time settings are those of our cluster and need adapting.

## Setup

1. `bash scripts/slurm/setup_env.sh` creates the Python environment.
2. Put your paths in `~/.lzd_env`, which every job reads:

   ```bash
   export LZD_DATA_ROOT=/path/to/data                # folder with the datasets, see configs/audit/datasets.yaml
   export DATA=/path/to/merged_CSVs.csv              # Cloud-DDoS-2024
   export LZD_VENV=$HOME/venvs/lzd
   export LZD_STORE=/path/to/large/storage           # optional: feature caches and per-flow scores
   export NTL_ROOT=/path/to/ntlflowlyzer             # re-extraction only
   export PCAP_DIR=/path/to/CIC-IDS2017/PCAPs        # re-extraction only
   export REEXTRACT_DIR=/path/to/output              # re-extraction only
   ```

3. `configs/audit/datasets.yaml` lists the six releases and the folder names it expects.

## Experiments

Run them from the repository root, in this order.

| Paper | Command | Results |
|---|---|---|
| Dataset audit (Section 5) | `bash scripts/slurm/submit_audit.sh`; for cPacket-IDS-2026 also `python scripts/leak_audit.py run bccc-cpacket-ids-2026 --keep-attacks` | `results/audit/`, `results/tables/audit-*.md` |
| Cloud-DDoS-2024: splits and baselines (Section 9) | `prepare.sbatch`, `baselines_cpu.sbatch`, `baselines_gpu.sbatch`, `diagnostics.sbatch` | `results/raw/`, `results/tables/{baselines,diagnostics}-*.md` |
| Compact feature set (Section 9) | `python scripts/run_baselines.py --protocol family --feature-set compact --models xgb` | `results/raw/.../xgb@compact_*` |
| Leaky vs. fixed on Cloud-DDoS-2024, IAT ablations, label-free remedies (Sections 6 and 9) | `leakage_prepare.sbatch`, then `leakage_runs.sbatch` | `results/leakage_paper/`, `results/tables/leakage-paper-*.md` |
| Leaky vs. fixed on the other releases (Section 6) | `bash scripts/slurm/submit_leak_grid.sh` | `results/leak_grid/`, `results/tables/leak-grid.md` |
| Injection study and transform sweep (Section 6) | `bash scripts/slurm/submit_injection_sweep.sh`, then `python scripts/summarize_injection_sweep.py` | `results/experiments/`, `results/tables/{injection,transform-sweep}.md` |
| Why LR and k-NN react to the leak (Section 6) | `bash scripts/slurm/submit_diag_sentinel.sh`; `python scripts/diag_knn_scores.py` | `results/experiments/diag_sentinel/` |
| Schedule confounding (Section 7) | `bash scripts/slurm/submit_confound.sh` | `results/confound/`, `results/tables/confound-*.md` |
| Root cause (Section 8) | see below | `results/rootcause/` |

Files ending in `.sbatch` are in `scripts/slurm/` and are submitted with `sbatch`.

## Root cause

**The one-packet rule on the released data.** It needs only the samples that the audit caches:

```bash
python scripts/rootcause_check.py cic2017=data/processed/audit/bccc-cic-ids2017-f0.05-s0.parquet --out results/rootcause/released
```

**Re-extraction from packets.** Download the CIC-IDS2017 packet captures from the
[dataset page](https://www.unb.ca/cic/datasets/ids-2017.html) and compare the MD5 checksum. Then:

```bash
bash scripts/slurm/setup_ntlflowlyzer.sh                       # builds with and without the patch, and a 3-flow check
bash scripts/slurm/submit_reextract.sh pilot                   # first 1 GB of Friday
bash scripts/slurm/submit_reextract.sh day Friday              # the whole day
BUILDS="v1udp-stock v1udp-patched" bash scripts/slurm/submit_reextract.sh day Friday     # with UDP
python scripts/compare_release.py --ours $REEXTRACT_DIR/day-Friday/v1-stock \
  --release $LZD_DATA_ROOT/BCCC-CIC-IDS2017 --out results/rootcause/day-Friday-vs-release
```

## Rebuild the tables from the committed results

```bash
python scripts/summarize_audit.py
python scripts/summarize_results.py
python scripts/summarize_leakage_paper.py
python scripts/summarize_leak_grid.py
python scripts/summarize_injection_sweep.py
python scripts/summarize_diag_sentinel.py
python scripts/summarize_confound.py
```

`diagnostics`, `time-window-check` and the k-NN score analysis need per-flow scores, which are not committed because of
their size. Models outside the scope of the paper were removed from the first two tables.

## Literature audit

`docs/literature-audit.csv` lists the papers we checked: how they treat the IAT columns, which split they use and their
headline result, each as stated on the page linked in the last column.
