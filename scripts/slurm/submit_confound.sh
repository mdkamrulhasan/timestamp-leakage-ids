#!/bin/bash
# Submit confounding (schedule confounding) for every audited dataset on the cluster, then the cross-dataset summary.
#   bash scripts/slurm/submit_confound.sh                     # all six datasets
#   bash scripts/slurm/submit_confound.sh bccc-cic-ids2017    # a subset
# Independent of every other running job: it only reads the cached audit samples in data/processed/audit/.
# cPacket-IDS-2026 uses the --keep-attacks cache (every attack flow) when it exists, else the plain 5% sample.
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p logs
ALL="bccc-cpacket-cloud-ddos-2024 bccc-cic-ids2017 bccc-cpacket-ids-2026 bccc-aposemat-iot-bot-2024 cse-cic-ids2018-original nf-unsw-nb15-v3"
DATASETS=${*:-$ALL}
jids=()
for d in $DATASETS; do
  extra=""; res=""
  case $d in
    bccc-cpacket-ids-2026)
      res="--mem=160G --time=12:00:00"            # 8M flows x ~330 columns
      if ls data/processed/audit/$d-allattacks-f0.05-s0.parquet >/dev/null 2>&1; then extra="--keep-attacks"; fi ;;
    bccc-aposemat-iot-bot-2024) res="--mem=128G --time=10:00:00" ;;   # 5.3M flows
    cse-cic-ids2018-original) res="--mem=96G" ;;
  esac
  # Caches from before the naming fix are named <dataset>-f0.parquet; confound_check.py renames them.
  stem=data/processed/audit/$d${extra:+-allattacks}
  if ! ls $stem-f0.05-s0.parquet >/dev/null 2>&1 && ! ls $stem-f0.parquet >/dev/null 2>&1; then
    echo "$d: no cached audit sample in data/processed/audit/ (run the audit first); skipped"; continue
  fi
  jid=$(sbatch --parsable $res --job-name="confound-$d" scripts/slurm/confound.sbatch "$d" $extra)
  echo "$d ${extra} -> job $jid"
  jids+=("$jid")
done
[ ${#jids[@]} -eq 0 ] && { echo "nothing submitted"; exit 1; }
dep=$(IFS=:; echo "${jids[*]}")
sbatch --dependency=afterany:$dep --job-name=confound-summary --partition=cpu,bigmem --cpus-per-task=1 --mem=4G \
  --time=00:10:00 \
  scripts/slurm/run.sbatch python scripts/summarize_confound.py
echo "Summary job queued after: $dep"
