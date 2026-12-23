#!/bin/bash
# Submit the leak audit for every dataset on the cluster, sized per dataset, then the matrix summary.
#   bash scripts/slurm/submit_audit.sh                 # all datasets below
#   bash scripts/slurm/submit_audit.sh nf-unsw-nb15-v3 bccc-cic-ids2017
# Extra sbatch options (e.g. -A <account>) can go in SBATCH_* env vars.
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p logs
ALL="nf-unsw-nb15-v3 bccc-cic-ids2017 bccc-cpacket-ids-2026 bccc-aposemat-iot-bot-2024 cse-cic-ids2018-original bccc-cpacket-cloud-ddos-2024"
DATASETS=${*:-$ALL}
jids=()
for d in $DATASETS; do
  case $d in
    cse-cic-ids2018-original|bccc-aposemat-iot-bot-2024|bccc-cpacket-ids-2026) res="--mem=128G --time=10:00:00" ;;   # 7 GB of CSV / 35 GB benign file / 17 GB of zips
    *) res="" ;;
  esac
  jid=$(sbatch --parsable $res --job-name="audit-$d" scripts/slurm/audit.sbatch "$d")
  echo "$d -> job $jid"
  jids+=("$jid")
done
dep=$(IFS=:; echo "${jids[*]}")
sbatch --dependency=afterany:$dep --job-name=audit-matrix --partition=cpu,bigmem --cpus-per-task=1 --mem=4G \
  --time=00:10:00 \
  scripts/slurm/run.sbatch python scripts/summarize_audit.py
echo "Matrix job queued after: $dep"
