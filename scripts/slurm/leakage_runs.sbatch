#!/bin/bash
#SBATCH --job-name=lzd-leak-runs
#SBATCH --partition=cpu,bigmem
#SBATCH --cpus-per-task=12
#SBATCH --mem=96G
#SBATCH --time=12:00:00
#SBATCH --array=0-4
#SBATCH --output=logs/%x-%A_%a.out
# Memory: peak is one fold in RAM (train <= ~0.6M x 313 float32, test <= ~0.25M) plus RF/IF; ~10-20 GB.
# Leakage paper, step 2 (after leakage_prepare.sbatch). CPU only; tasks run in parallel. Resumable: finished
# runs are skipped, so resubmitting after a time-out continues. Results go to results/leakage_paper/ and
# results/tables/; nothing in results/raw/ is touched.
#   0  leak audit, leaky data, family holdout: LR, RF, XGBoost, MLP, IF x 3 seeds
#   1  leak audit, leaky data, random split + day2 holdout
#   2  fixed data, day2 holdout (all models) + IAT-only / no-IAT ablations (XGBoost, both copies)
#   3  Bypass remedies (benign envelope, header-feature IF, fusion with XGBoost), all family folds
#   4  scenario clustering vs. families + attack time-window check (part 2 uses the saved scores)
source scripts/slurm/common.sh
set -e
export CUDA_VISIBLE_DEVICES=     # CPU node: XGBoost and the MLP run on CPU
DS=bccc-cpacket-cloud-ddos-2024
LK=$DS-leaky
LP=results/leakage_paper
N=$SLURM_CPUS_PER_TASK
MODELS="logreg rf xgb mlp iforest"
SEEDS=${SEEDS:-"0 1 2"}   # e.g. sbatch --export=ALL,SEEDS=0 ... for a quick single-seed pass
run() { python scripts/run_baselines.py --n-jobs $N --seeds $SEEDS "$@"; }
case $SLURM_ARRAY_TASK_ID in
  0) run --dataset $LK --protocol family --models $MODELS --out $LP/raw/$LK --scores-out $LP/scores/$LK ;;
  1) run --dataset $LK --protocol random --models $MODELS --out $LP/raw/$LK --scores-out $LP/scores/$LK
     run --dataset $LK --protocol extra  --models $MODELS --out $LP/raw/$LK --scores-out $LP/scores/$LK ;;
  2) run --dataset $DS --protocol extra  --models $MODELS --out $LP/raw/$DS --scores-out $LP/scores/$DS
     for D in $DS $LK; do for FS in cols:iat drop:iat; do for P in random family; do
       run --dataset $D --protocol $P --models xgb --feature-set $FS --out $LP/raw/$D --scores-out $LP/scores/$D
     done; done; done ;;
  3) python scripts/bypass_remedies.py --dataset $DS --protocol family --seeds $SEEDS --n-jobs $N ;;
  4) python scripts/scenario_similarity.py --dataset $DS --n-jobs $N
     python scripts/time_window_check.py --config configs/data/cloud_ddos_2024.yaml --data-dir "$DATA" ;;
esac
echo "task $SLURM_ARRAY_TASK_ID done"
