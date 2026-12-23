#!/bin/bash
#SBATCH --job-name=lzd-prepare
#SBATCH --partition=cpu
#SBATCH --cpus-per-task=8
#SBATCH --mem=96G
#SBATCH --time=02:00:00
#SBATCH --output=logs/%x-%j.out
# Builds splits (random / scenario / family) and the feature cache. Run once.
source scripts/slurm/common.sh
python scripts/eda.py        --config configs/data/cloud_ddos_2024.yaml --data-dir "$DATA" --out results/tables/eda-cloud-ddos-2024.md
python scripts/make_splits.py --config configs/data/cloud_ddos_2024.yaml --data-dir "$DATA"
