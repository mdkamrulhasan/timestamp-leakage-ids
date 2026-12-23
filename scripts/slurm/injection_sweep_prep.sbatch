#!/bin/bash
#SBATCH --job-name=lzd-inj-prep
#SBATCH --partition=cpu,bigmem
#SBATCH --cpus-per-task=4
#SBATCH --mem=48G
#SBATCH --time=01:00:00
#SBATCH --output=logs/%x-%j.out
# Injection and transform-sweep step 0: each flow's capture time, row-aligned with the fixed and leaky feature caches
# (data/processed/<dataset>/timestamp.npy). Reads only the label and timestamp columns of $DATA (~5-10 min).
source scripts/slurm/common.sh
set -e
python scripts/save_timestamps.py --config configs/data/cloud_ddos_2024.yaml --data-dir "$DATA" \
    --also bccc-cpacket-cloud-ddos-2024-leaky
