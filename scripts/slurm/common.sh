# Sourced by the sbatch scripts. Per-user paths can live in ~/.lzd_env (sourced first), e.g.
#   export DATA=/path/to/data/BCCC-cPacket-Cloud-DDoS-2024/merged_CSVs.csv
#   export LZD_VENV=/path/to/storage/venvs/lzd      # venv off the 50 GB home quota
#   export LZD_STORE=/path/to/storage/lzd           # leak-grid feature caches + per-flow scores, off the home quota
[ -f "$HOME/.lzd_env" ] && source "$HOME/.lzd_env"
export DATA=${DATA:-/path/to/data/merged_CSVs.csv}
export LZD_VENV=${LZD_VENV:-$HOME/venvs/lzd}
export PYTHONUNBUFFERED=1   # write log lines as they happen, not in buffered chunks
source "$LZD_VENV/bin/activate"
cd "$SLURM_SUBMIT_DIR"
mkdir -p logs
echo "host=$(hostname) job=$SLURM_JOB_ID data=$DATA"
