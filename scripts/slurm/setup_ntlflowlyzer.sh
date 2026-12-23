#!/bin/bash
# One-time setup for the root-cause test (re-extraction from packets), on a login node, from the repo root:
#   bash scripts/slurm/setup_ntlflowlyzer.sh
# Clones NTLFlowLyzer four times (two commits, each as released and with the one-function fix in
# third_party/ntlflowlyzer/iat-single-packet.patch), installs its three dependencies into the lzd venv, and runs
# a 3-flow smoke test that must show the leak in the stock builds and not in the patched ones. About a minute.
set -euo pipefail
[ -f "$HOME/.lzd_env" ] && source "$HOME/.lzd_env"
REPO=$(pwd)
NTL_ROOT=${NTL_ROOT:-/path/to/project/tools/ntlflowlyzer}
# Builds (directory name -> commit):
#   v1-stock / v1-patched          NLFlowLyzer-V1.0, c5406e1 (Nov 2023): the code BCCC-CIC-IDS2017 was made with
#                                  (Pietikainen, arXiv 2612.12931, reproduces the release's TCP rows with it)
#   master-stock / master-patched  NTLFlowLyzer master d99cd53 (May 2026): what a user gets today
#   v1udp-stock / v1udp-patched    V1.0 with its commented-out UDP test re-enabled (third_party/ntlflowlyzer/v1-udp.patch),
#                                  which per arXiv 2612.12931 reproduces the release's UDP rows; TCP handling unchanged
# calculate_IAT is identical in both; the patch only changes it.
V1_COMMIT=c5406e145e307ce66bf97fca886781965bd56ae8
MASTER_COMMIT=d99cd5377faaed53b39450ce262652902501188d
source "${LZD_VENV:-$HOME/venvs/lzd}/bin/activate"
pip install --no-cache-dir dpkt multipledispatch scipy
mkdir -p "$NTL_ROOT"
ALL_BUILDS="v1-stock v1-patched master-stock master-patched v1udp-stock v1udp-patched"
for b in $ALL_BUILDS; do
  c=$MASTER_COMMIT; [[ $b == v1* ]] && c=$V1_COMMIT
  if [ ! -d "$NTL_ROOT/$b/.git" ]; then git clone -q https://github.com/ahlashkari/NTLFlowLyzer.git "$NTL_ROOT/$b"; fi
  git -C "$NTL_ROOT/$b" checkout -q --force "$c"
  git -C "$NTL_ROOT/$b" clean -qfd
  if [[ $b == v1udp-* ]]; then git -C "$NTL_ROOT/$b" apply "$REPO/third_party/ntlflowlyzer/v1-udp.patch"; fi
  if [[ $b == *-patched ]]; then
    mod=$(ls -d "$NTL_ROOT/$b"/N*FlowLyzer | xargs -n1 basename)   # NLFlowLyzer in V1.0, NTLFlowLyzer later
    sed "s#NTLFlowLyzer/features/utils.py#$mod/features/utils.py#g" "$REPO/third_party/ntlflowlyzer/iat-single-packet.patch" \
      | git -C "$NTL_ROOT/$b" apply
    git -C "$NTL_ROOT/$b" diff --stat
  fi
done
# Smoke test
T=$(mktemp -d)
python scripts/make_test_pcap.py "$T/test.pcap"
args=()
for b in $ALL_BUILDS; do
  mod=$(ls -d "$NTL_ROOT/$b"/N*FlowLyzer | xargs -n1 basename)
  printf '{"pcap_file_address": "%s", "output_file_address": "%s", "label": "smoke", "number_of_threads": 1, "activity_timeout": 300, "max_flow_duration": 120000, "floating_point_unit": ".4f"}\n' \
    "$T/test.pcap" "$T/$b.csv" > "$T/$b.json"
  (cd "$T" && TZ=America/Toronto PYTHONPATH="$NTL_ROOT/$b" python -m "$mod" -c "$T/$b.json" > "$T/$b.log" 2>&1)
  args+=("$b=$T/$b.csv")
done
python scripts/rootcause_check.py "${args[@]}" --out "$T/smoke" | grep -A8 "^| run | flows"
echo "Expected: v1-stock and master-stock 66.67% flows with epoch IAT (3 TCP flows; UDP skipped), v1udp-stock 75.00% (4 flows),"
echo "          every *-patched build 0.00%."
echo "NTL_ROOT=$NTL_ROOT  (set NTL_ROOT in ~/.lzd_env if you change it)"
