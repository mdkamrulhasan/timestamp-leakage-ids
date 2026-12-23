#!/bin/bash
#SBATCH --job-name=lzd-base-gpu
#SBATCH --partition=gpu
#SBATCH --gres=gpu:nvidia_h100_nvl:1   # cluster requires a GPU type; alt: quadro_rtx_8000
#SBATCH --exclude=g051                # H100 node with a hardware fault (drained 2026-11-27; jobs die in seconds)
#SBATCH --cpus-per-task=12
#SBATCH --mem=128G
#SBATCH --time=24:00:00
#SBATCH --array=0-2
#SBATCH --output=logs/%x-%A_%a.out
# XGBoost (CUDA) and MLP (PyTorch). Array task -> protocol.
source scripts/slurm/common.sh
nvidia-smi --query-gpu=name,memory.total --format=csv
# Fail instead of silently running on CPU (seen on some nodes: "CUDA unknown error").
python -c "import torch, sys; sys.exit(0 if torch.cuda.is_available() else 'No usable GPU on '+__import__('socket').gethostname())" || exit 1
PROTOCOLS=(family scenario random)
python scripts/run_baselines.py --protocol "${PROTOCOLS[$SLURM_ARRAY_TASK_ID]}" \
    --models xgb mlp --seeds 0 1 2
