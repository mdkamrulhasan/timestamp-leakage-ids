#!/bin/bash
#SBATCH --job-name=lzd-audit
#SBATCH --partition=cpu,bigmem
#SBATCH --cpus-per-task=8
#SBATCH --mem=64G
#SBATCH --time=04:00:00
#SBATCH --output=logs/%x-%j.out
# Cross-dataset timestamp-leak audit + time oracle for one dataset.
#   sbatch scripts/slurm/audit.sbatch <dataset> [extra args for scripts/leak_audit.py run]
# e.g. sbatch scripts/slurm/audit.sbatch nf-unsw-nb15-v3
#      sbatch scripts/slurm/audit.sbatch bccc-cse-cic-ids2018 --sample-frac 0.02
# <dataset> is a name from configs/audit/datasets.yaml (or a CSV file / folder).
# Data root: /path/to/project/data (override with LZD_DATA_ROOT in ~/.lzd_env).
# Writes results/tables/audit-<dataset>.md and results/audit/<dataset>.json; the 5% sample is cached in
# data/processed/audit/ (git-ignored), so a rerun with other check options skips the read.
source scripts/slurm/common.sh
set -e
export OMP_NUM_THREADS=${SLURM_CPUS_PER_TASK:-8}
NAME=$1; shift
start=$(date +%s)
python scripts/leak_audit.py run "$NAME" "$@"
echo "wall time: $(( $(date +%s) - start )) s   (peak memory: sacct -j $SLURM_JOB_ID -o JobID,MaxRSS,Elapsed)"
