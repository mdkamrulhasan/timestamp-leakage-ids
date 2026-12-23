#!/bin/bash
#SBATCH --job-name=lzd-inj-inject
#SBATCH --partition=cpu,bigmem
#SBATCH --cpus-per-task=12
#SBATCH --mem=96G
#SBATCH --time=24:00:00
#SBATCH --array=0-8
#SBATCH --output=logs/%x-%A_%a.out
# Injection study: sentinel injection into the fixed Cloud-DDoS-2024 data (scripts/run_injection.py, REPRODUCE.md).
# CPU only. Resumable: finished runs are skipped, so resubmitting after a time-out continues.
#   0-3  synthetic, inside: one family fold each (syn, ack_rst, bypass, misc)   6 rates x 5 models x 3 seeds = 90 fits
#   4    synthetic, inside: random split                                          90 fits
#   5    synthetic, inside: later-day holdout (extra/day2)                       90 fits
#   6    synthetic, after:  later-day holdout, training cut before day-2 attacks 90 fits
#   7    replay (released sentinel values), inside: family folds, 4 rates, 4 models  192 fits
#   8    replay, inside: random split                                            48 fits
source scripts/slurm/common.sh
set -e
export CUDA_VISIBLE_DEVICES=
N=$SLURM_CPUS_PER_TASK
SEEDS=${SEEDS:-"0 1 2"}
RATES="0 0.01 0.05 0.2 0.69 1"
run() { python scripts/run_injection.py --n-jobs $N --seeds $SEEDS "$@"; }
FOLDS=(syn ack_rst bypass misc)
T=$SLURM_ARRAY_TASK_ID
case $T in
  0|1|2|3) run --protocol family --folds ${FOLDS[$T]} --rates $RATES ;;
  4) run --protocol random --rates $RATES ;;
  5) run --protocol extra --folds day2 --rates $RATES ;;
  6) run --protocol extra --folds day2 --overlap after --rates $RATES ;;
  7) run --protocol family --mode replay --rates 0.01 0.05 0.2 0.69 --models logreg rf xgb mlp ;;
  8) run --protocol random --mode replay --rates 0.01 0.05 0.2 0.69 --models logreg rf xgb mlp ;;
esac
echo "task $T done"
