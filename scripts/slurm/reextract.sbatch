#!/bin/bash
#SBATCH --job-name=lzd-reextract
#SBATCH --partition=cpu,bigmem
#SBATCH --cpus-per-task=4
#SBATCH --mem=64G
#SBATCH --time=04:00:00
#SBATCH --output=logs/%x-%j.out
# extract flows from one PCAP with one NTLFlowLyzer build (see setup_ntlflowlyzer.sh).
#   sbatch scripts/slurm/reextract.sbatch <v1-stock|v1-patched|master-stock|master-patched> <in.pcap> <out_dir>
# Every build gets V1.0's shipped settings (activity_timeout 300, max_flow_duration 120000, 4 decimals), so builds
# differ only in code.
# Writes <out_dir>/<pcap name>.csv. The timestamp column is written with datetime.fromtimestamp, i.e. in the
# job's local time zone; TZ=America/Toronto reproduces the BCCC releases (IAT epochs stay UTC either way).
# NTLFlowLyzer is pure Python and its threads share the GIL, so more CPUs help little; RAM grows with the
# number of open flows. Use submit_reextract.sh, which sizes the jobs.
source scripts/slurm/common.sh
set -euo pipefail
VERSION=$1; PCAP=$2; OUT=$3
NTL_ROOT=${NTL_ROOT:-/path/to/project/tools/ntlflowlyzer}
[ -d "$NTL_ROOT/$VERSION" ] || { echo "no $NTL_ROOT/$VERSION: run scripts/slurm/setup_ntlflowlyzer.sh"; exit 1; }
MOD=$(ls -d "$NTL_ROOT/$VERSION"/N*FlowLyzer | xargs -n1 basename)   # NLFlowLyzer (V1.0) or NTLFlowLyzer
mkdir -p "$OUT"
base=$(basename "$PCAP" .pcap)
cfg="$OUT/$base.config.json"
cat > "$cfg" <<JSON
{
  "pcap_file_address": "$PCAP",
  "output_file_address": "$OUT/$base.csv",
  "label": "$base",
  "number_of_threads": ${SLURM_CPUS_PER_TASK:-4},
  "activity_timeout": 300,
  "max_flow_duration": 120000,
  "floating_point_unit": ".4f",
  "read_packets_count_value_log_info": 5000000,
  "max_rows_number": 1000000000000
}
JSON
echo "version=$VERSION commit=$(git -C "$NTL_ROOT/$VERSION" rev-parse --short HEAD) dirty=$(git -C "$NTL_ROOT/$VERSION" diff --quiet && echo no || echo yes)"
echo "pcap=$PCAP ($(du -h "$PCAP" | cut -f1)) out=$OUT"
start=$(date +%s)
(cd "$OUT" && TZ=America/Toronto PYTHONPATH="$NTL_ROOT/$VERSION" python -m "$MOD" -c "$cfg")
secs=$(( $(date +%s) - start ))
echo "flows: $(( $(cat "$OUT/$base".csv* | wc -l) - $(ls "$OUT/$base".csv* | wc -l) ))"
echo "wall time: $secs s   (peak memory: sacct -j $SLURM_JOB_ID -o JobID,MaxRSS,Elapsed)"
echo "{\"version\": \"$VERSION\", \"pcap\": \"$PCAP\", \"bytes\": $(stat -c %s "$PCAP"), \"seconds\": $secs, \"job\": \"$SLURM_JOB_ID\"}" > "$OUT/$base.timing.json"
