#!/bin/bash
#SBATCH --job-name=lzd-confound
#SBATCH --partition=cpu,bigmem
#SBATCH --cpus-per-task=16
#SBATCH --mem=64G
#SBATCH --time=06:00:00
#SBATCH --output=logs/%x-%j.out
# Schedule confounding (confounding) for one dataset, on the cached 5% audit sample.
#   sbatch scripts/slurm/confound.sbatch <dataset> [extra args for scripts/confound_check.py]
# e.g. sbatch scripts/slurm/confound.sbatch bccc-cic-ids2017
#      sbatch scripts/slurm/confound.sbatch bccc-cpacket-ids-2026 --keep-attacks
# Needs data/processed/audit/<dataset>-f0.05-s0.parquet from `scripts/leak_audit.py run`. Stops if missing.
# Writes results/confound/<dataset>.json and results/tables/confound-<dataset>.md.
source scripts/slurm/common.sh
set -e
export OMP_NUM_THREADS=${SLURM_CPUS_PER_TASK:-16}
NAME=$1; shift
start=$(date +%s)
python scripts/confound_check.py "$NAME" "$@"
echo "wall time: $(( $(date +%s) - start )) s   (peak memory: sacct -j $SLURM_JOB_ID -o JobID,MaxRSS,Elapsed)"
