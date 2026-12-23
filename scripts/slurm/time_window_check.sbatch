#!/bin/bash
#SBATCH --job-name=lzd-timewin
#SBATCH --partition=cpu
#SBATCH --cpus-per-task=8
#SBATCH --mem=48G
#SBATCH --time=01:00:00
#SBATCH --output=logs/%x-%j.out
# Attack time-window check: can benign traffic during attack windows be told apart, and do detectors flag it
# more often? Part 2 uses whatever saved scores exist, so rerun after baselines / step 4 jobs finish.
# Writes results/tables/time-window-check-bccc-cpacket-cloud-ddos-2024.md
source scripts/slurm/common.sh
python scripts/time_window_check.py --config configs/data/cloud_ddos_2024.yaml --data-dir "$DATA" "$@"
