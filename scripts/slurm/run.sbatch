#!/bin/bash
#SBATCH --job-name=lzd-run
#SBATCH --partition=cpu,bigmem
#SBATCH --cpus-per-task=1
#SBATCH --mem=8G
#SBATCH --time=01:00:00
#SBATCH --output=logs/%x-%j.out
# Run one command with the lzd environment (venv, ~/.lzd_env), e.g.
#   sbatch --mem=32G --job-name=rc-vs-release scripts/slurm/run.sbatch python scripts/compare_release.py --ours ... --release ...
# Use this instead of `sbatch --wrap="source scripts/slurm/common.sh; ..."`: --wrap runs under /bin/sh, where
# `source` does not exist ("source: not found") and the venv is silently not activated.
source scripts/slurm/common.sh
set -euo pipefail
start=$(date +%s)
"$@"
echo "wall time: $(( $(date +%s) - start )) s"
