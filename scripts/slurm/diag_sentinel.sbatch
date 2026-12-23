#!/bin/bash
#SBATCH --job-name=diag-sentinel
#SBATCH --partition=cpu,bigmem
#SBATCH --cpus-per-task=12
#SBATCH --mem=64G
#SBATCH --time=12:00:00
#SBATCH --array=0-6
#SBATCH --output=logs/%x-%A_%a.out
# Diagnostics for the two unexplained results in the paper (REPRODUCE.md).
#   0-1  logistic regression on BCCC-CIC-IDS2017: held-out ddos, portscan   (9 views x 3 seeds)
#   2-6  k-NN on Cloud-DDoS-2024: syn ack_rst bypass misc random            (5 views x 3 transforms x 3 seeds)
# Resumable: finished runs are skipped, so resubmitting after a time-out continues.
source scripts/slurm/common.sh
set -e
export CUDA_VISIBLE_DEVICES=
FOLDS=(ddos portscan syn ack_rst bypass misc random)
i=$SLURM_ARRAY_TASK_ID
if [ "$i" -lt 2 ]; then W=lr; else W=knn; fi
start=$(date +%s)
python scripts/diag_sentinel.py $W --folds ${FOLDS[$i]} --seeds ${SEEDS:-0 1 2} --n-jobs $SLURM_CPUS_PER_TASK
echo "task $i ($W ${FOLDS[$i]}) done in $(( $(date +%s) - start )) s"
