#!/bin/bash
#SBATCH --job-name=lzd-leak-prep
#SBATCH --partition=cpu,bigmem
#SBATCH --cpus-per-task=8
#SBATCH --mem=96G
#SBATCH --time=02:00:00
#SBATCH --output=logs/%x-%j.out
# Leakage paper, step 1: a deliberately LEAKY copy of the data (IAT timestamps kept) for the leak audit, with
# the same splits as the fixed data, plus the later-day ("day2") holdout fold for both copies.
# Needs the fixed-data feature cache from prepare.sbatch (already on the cluster).
source scripts/slurm/common.sh
set -e
python scripts/make_splits.py --config configs/data/cloud_ddos_2024_leaky.yaml --data-dir "$DATA" --allow-epoch
python scripts/make_extra_splits.py --config configs/data/cloud_ddos_2024.yaml
python scripts/make_extra_splits.py --config configs/data/cloud_ddos_2024_leaky.yaml
