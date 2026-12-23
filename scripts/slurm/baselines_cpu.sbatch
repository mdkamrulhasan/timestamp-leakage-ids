#!/bin/bash
#SBATCH --job-name=lzd-base-cpu
#SBATCH --partition=cpu
#SBATCH --cpus-per-task=40
#SBATCH --mem=192G
#SBATCH --time=24:00:00
#SBATCH --array=0-2
#SBATCH --output=logs/%x-%A_%a.out
# Logistic regression, random forest, isolation forest. Array task -> protocol.
source scripts/slurm/common.sh
PROTOCOLS=(family scenario random)
python scripts/run_baselines.py --protocol "${PROTOCOLS[$SLURM_ARRAY_TASK_ID]}" \
    --models logreg rf iforest --seeds 0 1 2 --n-jobs "$SLURM_CPUS_PER_TASK"
