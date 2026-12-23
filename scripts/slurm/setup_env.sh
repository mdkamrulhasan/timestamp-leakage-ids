#!/bin/bash
# One-time setup on a login node, from the repo root:
#   bash scripts/slurm/setup_env.sh
# If `python3 --version` is < 3.10, first find a newer one with `module avail python`
# and `module load <that module>` (also add that line to ~/.bashrc).
set -euo pipefail
[ -f "$HOME/.lzd_env" ] && source "$HOME/.lzd_env"
VENV=${LZD_VENV:-$HOME/venvs/lzd}
python3 -m venv "$VENV"
source "$VENV/bin/activate"
pip install --no-cache-dir --upgrade pip
# --no-cache-dir: the pip cache in ~/.cache counts against the 50 GB home quota
pip install --no-cache-dir torch==2.8.0
pip install --no-cache-dir -r requirements.txt
python -c "import torch, xgboost, sklearn; print('torch', torch.__version__, '| cuda build', torch.version.cuda, '| xgboost', xgboost.__version__)"
echo "Done. Activate with: source $VENV/bin/activate"
