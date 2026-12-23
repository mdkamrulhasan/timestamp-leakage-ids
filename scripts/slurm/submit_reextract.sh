#!/bin/bash
# re-extract CIC-IDS2017 PCAPs with stock and patched NTLFlowLyzer, then compare (scripts/rootcause_check.py).
# Builds: $BUILDS (default "v1-stock v1-patched": NLFlowLyzer-V1.0, the code behind BCCC-CIC-IDS2017); add
# "master-stock master-patched" to also run today's master.
#   bash scripts/slurm/submit_reextract.sh pilot            # first 1 GB of Friday, both versions (~1-3 h guess)
#   bash scripts/slurm/submit_reextract.sh day Friday       # one whole day, both versions
#   bash scripts/slurm/submit_reextract.sh full             # all five days, both versions
# PCAPs are read from $PCAP_DIR (default /path/to/project/data/CIC-IDS2017/PCAPs, file names as
# released by UNB: Monday-WorkingHours.pcap, ..., Wednesday-workingHours.pcap). Output goes to
# $REEXTRACT_DIR/<run>/<build>/ (default /path/to/project/data/CIC-IDS2017-reextract) and the
# comparison to results/rootcause/<run>.{md,json}. Set PILOT_TIME / DAY_TIME / DAY_MEM to resize the jobs once
# the pilot has given a GB/h rate (logged in each job's .timing.json).
set -euo pipefail
cd "$(dirname "$0")/../.."
[ -f "$HOME/.lzd_env" ] && source "$HOME/.lzd_env"
mkdir -p logs
PCAP_DIR=${PCAP_DIR:-/path/to/project/data/CIC-IDS2017/PCAPs}
REEXTRACT_DIR=${REEXTRACT_DIR:-/path/to/project/data/CIC-IDS2017-reextract}
MODE=${1:-pilot}
BUILDS=${BUILDS:-v1-stock v1-patched}
source "${LZD_VENV:-$HOME/venvs/lzd}/bin/activate"
case $MODE in
  pilot) RUN=pilot-friday-1gb; RES="--time=${PILOT_TIME:-08:00:00} --mem=${PILOT_MEM:-32G}"
         mkdir -p "$REEXTRACT_DIR/$RUN"
         SLICE="$REEXTRACT_DIR/$RUN/Friday-first1GB.pcap"
         if [ ! -s "$SLICE" ]; then
           src=$(ls "$PCAP_DIR"/Friday-WorkingHours.pcap* 2>/dev/null | head -1)
           [ -n "$src" ] || { echo "no Friday-WorkingHours.pcap(ng) in $PCAP_DIR"; exit 1; }
           python scripts/pcap_slice.py sniff "$src"        # stops here with a clear message for HTML/zip/empty files
           python scripts/pcap_slice.py head "$src" "$SLICE" --max-bytes 1e9   # reads pcap or pcapng, writes classic pcap
         fi
         PCAPS=("$SLICE") ;;
  day)   d=${2:?give a day, e.g. Friday}; RUN=day-$d; RES="--time=${DAY_TIME:-48:00:00} --mem=${DAY_MEM:-128G}"
         mapfile -t PCAPS < <(ls "$PCAP_DIR"/"$d"-*orking[Hh]ours.pcap* 2>/dev/null | head -1) ;;
  full)  RUN=full; RES="--time=${DAY_TIME:-48:00:00} --mem=${DAY_MEM:-128G}"
         mapfile -t PCAPS < <(ls "$PCAP_DIR"/*orking[Hh]ours.pcap* 2>/dev/null) ;;
  *) echo "usage: $0 pilot | day <Monday..Friday> | full"; exit 1 ;;
esac
[ ${#PCAPS[@]} -gt 0 ] || { echo "no matching captures in $PCAP_DIR"; exit 1; }
jids=()
for p in "${PCAPS[@]}"; do
  [ -s "$p" ] || { echo "missing $p"; exit 1; }
  kind=$(python scripts/pcap_slice.py sniff "$p") || { echo "$p: $kind"; exit 1; }
  echo "$(basename "$p"): $kind"
  convdep=""
  if [[ $kind == pcapng* ]]; then
    # NTLFlowLyzer reads classic pcap only: convert once (exact for microsecond captures), builds wait for it.
    mkdir -p "$REEXTRACT_DIR/converted"
    conv="$REEXTRACT_DIR/converted/$(basename "${p%.pcapng}" .pcap).pcap"
    if [ ! -s "$conv" ]; then
      cj=$(sbatch --parsable --partition=cpu,bigmem --cpus-per-task=1 --mem=4G --time=04:00:00 \
           --job-name="rc-convert-$(basename "$conv" .pcap)" \
           scripts/slurm/run.sbatch python scripts/pcap_slice.py convert "$p" "$conv")
      echo "  pcapng -> $conv (job $cj)"
      convdep="--dependency=afterok:$cj"
    fi
    p=$conv
  fi
  for v in $BUILDS; do
    jid=$(sbatch --parsable $RES $convdep --job-name="rc-$v-$(basename "$p" .pcap)" scripts/slurm/reextract.sbatch "$v" "$p" "$REEXTRACT_DIR/$RUN/$v")
    echo "$v $(basename "$p") -> job $jid"
    jids+=("$jid")
  done
done
dep=$(IFS=:; echo "${jids[*]}")
cmp=""; for v in $BUILDS; do cmp+=" $v=$REEXTRACT_DIR/$RUN/$v"; done
tag=""; [[ $BUILDS == *v1udp* ]] && tag+="-udp"; [[ $BUILDS == *master* ]] && tag+="-master"
sbatch --dependency=afterok:$dep --job-name=rc-compare-$RUN --partition=cpu,bigmem --cpus-per-task=2 --mem=${CMP_MEM:-64G} \
  --time=02:00:00 scripts/slurm/run.sbatch python scripts/rootcause_check.py $cmp --out results/rootcause/$RUN$tag
echo "Comparison queued after: $dep  ->  results/rootcause/$RUN$tag.md"
