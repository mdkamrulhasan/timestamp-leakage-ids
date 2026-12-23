#!/bin/bash
# Submit the LR / k-NN diagnostics on the cluster, from the repo root (REPRODUCE.md):
#   SEEDS=0 bash scripts/slurm/submit_diag_sentinel.sh   # one seed first
#   bash scripts/slurm/submit_diag_sentinel.sh           # all three seeds; finished runs are skipped
# Needs the caches and splits of the leak grid (CIC-IDS2017) and the transform sweep (Cloud-DDoS-2024), which already exist from those runs.
set -e
CIC=bccc-cic-ids2017-grid DDOS=bccc-cpacket-cloud-ddos-2024
for f in data/processed/$CIC-leaky/X.npy data/processed/$CIC-fixed/fix.json data/splits/$CIC-leaky/family/ddos/train.npy \
         data/processed/$DDOS/X.npy data/processed/$DDOS-leaky/X.npy data/splits/$DDOS-leaky/family/bypass/train.npy; do
  [ -e "$f" ] || { echo "missing $f"; echo "CIC-IDS2017: see REPRODUCE.md; Cloud-DDoS: prepare.sbatch, leakage_prepare.sbatch"; exit 1; }
done
mkdir -p logs
j=$(sbatch --parsable --export="ALL,SEEDS=${SEEDS:-0 1 2}" scripts/slurm/diag_sentinel.sbatch)
s=$(sbatch --parsable --dependency=afterok:$j --job-name=diag-summary scripts/slurm/run.sbatch python scripts/summarize_diag_sentinel.py)
echo "runs $j, summary $s; watch: squeue -u \$USER"
