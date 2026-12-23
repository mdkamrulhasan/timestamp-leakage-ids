#!/bin/bash
#SBATCH --job-name=lzd-sweep-gpu
#SBATCH --partition=gpu
#SBATCH --gres=gpu:nvidia_h100_nvl:1   # cluster requires a GPU type; alt: quadro_rtx_8000 (about 2x slower)
#SBATCH --exclude=g051                # H100 node with a hardware fault (drained 2026-11-27)
#SBATCH --cpus-per-task=8
#SBATCH --mem=96G
#SBATCH --time=24:00:00
#SBATCH --array=0-9
#SBATCH --output=logs/%x-%A_%a.out
# Transform sweep, GPU part: FT-Transformer and MLP x inputs raw / signed-log / quantile, fixed and leaky data.
# Same task layout as sweep_cpu.sbatch (0-4 fixed, 5-9 leaky; syn ack_rst bypass misc random).
# 2 models x 3 transforms x 3 seeds = 18 fits per task; FT-Transformer ~10-25 min per fit on an H100. Resumable.
source scripts/slurm/common.sh
set -e
nvidia-smi --query-gpu=name,memory.total --format=csv
python -c "import torch, sys; sys.exit(0 if torch.cuda.is_available() else 'No usable GPU on '+__import__('socket').gethostname())" || exit 1
DS=bccc-cpacket-cloud-ddos-2024
DATAS=($DS $DS-leaky)
FOLDS=(syn ack_rst bypass misc random)
D=${DATAS[$((SLURM_ARRAY_TASK_ID / 5))]}
F=${FOLDS[$((SLURM_ARRAY_TASK_ID % 5))]}
if [ "$F" = random ]; then P=(--protocol random); else P=(--protocol family --folds $F); fi
python scripts/run_baselines.py --dataset $D "${P[@]}" --models ftt mlp \
    --transforms raw slog quantile --seeds ${SEEDS:-0 1 2} \
    --out results/experiments/sweep/raw/$D --scores-out "${LZD_STORE:+$LZD_STORE/}results/experiments/sweep/scores/$D"
echo "task $SLURM_ARRAY_TASK_ID ($D $F) done"
