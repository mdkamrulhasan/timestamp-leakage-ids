#!/bin/bash
#SBATCH --job-name=grid-grid
#SBATCH --partition=cpu,bigmem
#SBATCH --cpus-per-task=12
#SBATCH --mem=64G
#SBATCH --time=24:00:00
#SBATCH --array=0-23
#SBATCH --output=logs/%x-%A_%a.out
# step 2 for one dataset: the leaky-vs-fixed grid, one array task per (copy, protocol, model):
#   task = copy*12 + protocol*4 + model;  copy: leaky fixed;  protocol: random family extra(=later);
#   model: logreg rf xgb mlp.  3 seeds each (SEEDS=0 for a quick pass).
#   sbatch --export=ALL,DS=bccc-cic-ids2017 scripts/slurm/leak_grid.sbatch
# Resumable: a run whose JSON and scores exist is skipped, so resubmitting after a time-out continues.
# Results: results/leak_grid/raw/<DS>-grid-{leaky,fixed}/<protocol>/<fold>/<model>_seed<s>.json (commit these);
# per-flow scores in results/leak_grid/scores/ (git-ignored), or under $LZD_STORE/ when that is set (~/.lzd_env).
source scripts/slurm/common.sh
set -e
export CUDA_VISIBLE_DEVICES=     # CPU node: XGBoost and the MLP run on CPU
: "${DS:?set DS, e.g. sbatch --export=ALL,DS=bccc-cic-ids2017 ...}"
CAP=${CAP:-$(python -c "import yaml;print(yaml.safe_load(open('configs/leak_grid.yaml')).get('cap_per_label',50000))")}
COPIES=(leaky fixed); PROTOS=(random family extra); MODELS=(logreg rf xgb mlp)
i=$SLURM_ARRAY_TASK_ID
C=${COPIES[$((i / 12))]}; P=${PROTOS[$(((i / 4) % 3))]}; M=${MODELS[$((i % 4))]}
D=$DS-grid-$C
if [ "$P" != random ] && [ ! -d "data/splits/$D/$P" ]; then echo "no $P folds for $D (see results/leak_grid/prep-$DS.json)"; exit 0; fi
start=$(date +%s)
python scripts/run_baselines.py --dataset "$D" --protocol "$P" --models "$M" --seeds ${SEEDS:-0 1 2} \
  --cap-per-label "$CAP" --n-jobs "$SLURM_CPUS_PER_TASK" \
  --out "results/leak_grid/raw/$D" --scores-out "${LZD_STORE:+$LZD_STORE/}results/leak_grid/scores/$D"
echo "task $i ($C $P $M) done in $(( $(date +%s) - start )) s"
