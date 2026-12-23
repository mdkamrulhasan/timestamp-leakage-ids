#!/bin/bash
# Leaky-vs-fixed grid for every dataset below: prepare -> grid (24 array tasks) -> summary.
#   bash scripts/slurm/submit_leak_grid.sh                       # CIC-IDS2017 + IoT-Bot-2024
#   bash scripts/slurm/submit_leak_grid.sh bccc-cic-ids2017      # one dataset
#   SKIP_PREP=1 bash scripts/slurm/submit_leak_grid.sh ...       # caches already built
# Extra sbatch options (e.g. -A <account>) can go in SBATCH_* env vars.
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p logs
DATASETS=${*:-"bccc-cic-ids2017 bccc-aposemat-iot-bot-2024"}
all=()
for d in $DATASETS; do
  dep=""
  if [ -z "${SKIP_PREP:-}" ]; then
    case $d in
      bccc-cic-ids2017) res="--mem=96G --time=03:00:00" ;;    # whole release, 2.44 M flows
      *) res="" ;;                                              # 128G / 6 h default (IoT-Bot: 5.3 M-flow sample)
    esac
    p=$(sbatch --parsable $res --job-name="grid-prep-$d" scripts/slurm/leak_grid_prepare.sbatch "$d")
    echo "$d: prepare -> job $p"
    dep="--dependency=afterok:$p"
  fi
  g=$(sbatch --parsable $dep --job-name="grid-grid-$d" --export=ALL,DS="$d" scripts/slurm/leak_grid.sbatch)
  echo "$d: grid -> job array $g"
  all+=("$g")
done
dep=$(IFS=:; echo "${all[*]}")
sbatch --dependency=afterany:$dep --job-name=grid-summary --partition=cpu,bigmem --cpus-per-task=1 --mem=4G \
  --time=00:15:00 \
  scripts/slurm/run.sbatch python scripts/summarize_leak_grid.py
echo "Summary queued after: $dep"
