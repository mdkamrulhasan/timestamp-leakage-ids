#!/bin/bash
# Submit the injection study and the model/transform sweep on the cluster, from the repo root:
#   bash scripts/slurm/submit_injection_sweep.sh            # everything
#   SEEDS=0 bash scripts/slurm/submit_injection_sweep.sh    # quick single-seed pass first (rest fills in on resubmit)
# Needs the Cloud-DDoS-2024 caches and splits from the Cloud-DDoS-2024 runs (prepare.sbatch + leakage_prepare.sbatch).
set -e
DS=bccc-cpacket-cloud-ddos-2024
for d in data/processed/$DS data/processed/$DS-leaky data/splits/$DS/family data/splits/$DS/extra/day2 \
         data/splits/$DS-leaky/family; do
  [ -e "$d" ] || { echo "missing $d: run prepare.sbatch and leakage_prepare.sbatch first"; exit 1; }
done
mkdir -p logs
EXP=ALL,SEEDS=${SEEDS:-0 1 2}
if [ -f data/processed/$DS/timestamp.npy ] && [ -f data/processed/$DS-leaky/timestamp.npy ]; then
  DEP=()
  echo "timestamps already saved"
else
  p=$(sbatch --parsable scripts/slurm/injection_sweep_prep.sbatch)
  DEP=(--dependency=afterok:$p)
  echo "prep $p"
fi
echo "injection     $(sbatch --parsable "${DEP[@]}" --export="$EXP" scripts/slurm/injection.sbatch)"
echo "sweep cpu $(sbatch --parsable --export="$EXP" scripts/slurm/sweep_cpu.sbatch)"
echo "sweep gpu $(sbatch --parsable --export="$EXP" scripts/slurm/sweep_gpu.sbatch)"
echo "watch: squeue -u \$USER; when done: python scripts/summarize_injection_sweep.py"
