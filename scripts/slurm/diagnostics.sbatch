#!/bin/bash
#SBATCH --job-name=lzd-diagnose
#SBATCH --partition=cpu
#SBATCH --cpus-per-task=8
#SBATCH --mem=64G
#SBATCH --time=04:00:00
#SBATCH --output=logs/%x-%j.out
# Bootstrap CIs, per-scenario detection, shortcut checks and deep dives on saved baseline scores.
# Run after both baseline jobs: writes results/tables/diagnostics-bccc-cpacket-cloud-ddos-2024.md
source scripts/slurm/common.sh
python scripts/diagnose_baselines.py "$@"
