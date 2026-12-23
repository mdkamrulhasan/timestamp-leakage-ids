#!/bin/bash
#SBATCH --job-name=grid-prep
#SBATCH --partition=cpu,bigmem
#SBATCH --cpus-per-task=4
#SBATCH --mem=128G
#SBATCH --time=06:00:00
#SBATCH --output=logs/%x-%j.out
# step 1 for one dataset: leaky + fixed feature caches and shared splits (scripts/leak_grid_prepare.py).
#   sbatch scripts/slurm/leak_grid_prepare.sbatch <dataset>      # name in configs/leak_grid.yaml
# CIC-IDS2017 reads the whole release once (sample_frac 1.0, ~2.3 GB of CSV) and caches it as Parquet;
# IoT-Bot-2024 reuses the audit's 5% sample in data/processed/audit/ (no CSV read).
source scripts/slurm/common.sh
set -e
start=$(date +%s)
python scripts/leak_grid_prepare.py "$@"
echo "wall time: $(( $(date +%s) - start )) s   (peak memory: sacct -j $SLURM_JOB_ID -o JobID,MaxRSS,Elapsed)"
