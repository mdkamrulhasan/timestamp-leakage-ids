#!/bin/bash
#SBATCH --job-name=lzd-sweep-cpu
#SBATCH --partition=cpu,bigmem
#SBATCH --cpus-per-task=12
#SBATCH --mem=96G
#SBATCH --time=24:00:00
#SBATCH --array=0-9
#SBATCH --output=logs/%x-%A_%a.out
# Transform sweep, CPU part: LR, kNN, LightGBM, XGBoost x inputs raw / signed-log / quantile, on the fixed and the leaky
# Cloud-DDoS-2024 data (same splits). Task = data copy x fold: 0-4 fixed, 5-9 leaky; fold order
# syn ack_rst bypass misc random. 4 models x 3 transforms x 3 seeds = 36 fits per task. Resumable.
source scripts/slurm/common.sh
set -e
export CUDA_VISIBLE_DEVICES=
DS=bccc-cpacket-cloud-ddos-2024
DATAS=($DS $DS-leaky)
FOLDS=(syn ack_rst bypass misc random)
D=${DATAS[$((SLURM_ARRAY_TASK_ID / 5))]}
F=${FOLDS[$((SLURM_ARRAY_TASK_ID % 5))]}
if [ "$F" = random ]; then P=(--protocol random); else P=(--protocol family --folds $F); fi
python scripts/run_baselines.py --dataset $D "${P[@]}" --models logreg knn lgbm xgb \
    --transforms raw slog quantile --seeds ${SEEDS:-0 1 2} --n-jobs $SLURM_CPUS_PER_TASK \
    --out results/experiments/sweep/raw/$D --scores-out "${LZD_STORE:+$LZD_STORE/}results/experiments/sweep/scores/$D"
echo "task $SLURM_ARRAY_TASK_ID ($D $F) done"
