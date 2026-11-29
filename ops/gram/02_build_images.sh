#!/usr/bin/env bash
# Build the category harness images on the gram, in FROM-chain order, one at a time.
# Run as the normal user from the repo root (after 01_bootstrap.sh + `wsl --shutdown`):
#   bash ops/gram/02_build_images.sh            # web misc crypto rev pwn (default)
#   bash ops/gram/02_build_images.sh web misc   # only some lanes
#   bash ops/gram/02_build_images.sh mlsec      # torch image, only when needed
# Skips images that already exist. Stops before a build if the Windows disk (C:)
# has less than MIN_FREE_GB free. Logs go to ~/ctf_build_logs/.
set -euo pipefail
cd "$(dirname "$0")/../.."
MIN_FREE_GB="${MIN_FREE_GB:-25}"
LOGDIR="$HOME/ctf_build_logs"; mkdir -p "$LOGDIR"
LANES=("$@"); [ ${#LANES[@]} -eq 0 ] && LANES=(web misc crypto rev pwn)

# lane -> ordered "dockerfile|tag|context"
declare -A CHAIN=(
  [web]="Dockerfile.web|ctfagent-web:0.1|. Dockerfile.web2|ctfagent-web:0.2|. Dockerfile.web3|ctfagent-web:0.3|."
  [misc]="Dockerfile.misc|ctfagent-misc:0.1|. Dockerfile.misc2|ctfagent-misc:0.2|. Dockerfile.misc3|ctfagent-misc:0.3|. Dockerfile.misc4|ctfagent-misc:0.4|. Dockerfile.misc5|ctfagent-misc:0.5|. Dockerfile.misc6|ctfagent-misc:0.6|. Dockerfile.misc7|ctfagent-misc:0.7|docker/"
  [crypto]="Dockerfile.crypto|ctfagent-crypto:0.1|. Dockerfile.crypto2|ctfagent-crypto:0.2|."
  [rev]="Dockerfile.rev|ctfagent-rev:0.1|. Dockerfile.rev02|ctfagent-rev:0.2|. Dockerfile.rev03|ctfagent-rev:0.3|."
  [pwn]="Dockerfile.pwn|ctfagent-pwn:0.1|. Dockerfile.pwndbg|ctfagent-pwn:0.2|. Dockerfile.pwn03|ctfagent-pwn:0.3|."
  [mlsec]="Dockerfile.mlsec|ctfagent-mlsec:0.1|."
)

win_free_gb() { df -BG --output=avail /mnt/c 2>/dev/null | tail -1 | tr -dc 0-9; }

docker info >/dev/null 2>&1 || { echo "docker daemon not reachable (did you run 'wsl --shutdown' after 01_bootstrap?)"; exit 1; }
docker image inspect python:3.12-slim-bookworm >/dev/null 2>&1 || docker pull python:3.12-slim-bookworm

for lane in "${LANES[@]}"; do
  [ -n "${CHAIN[$lane]:-}" ] || { echo "unknown lane: $lane"; exit 2; }
  for spec in ${CHAIN[$lane]}; do
    IFS='|' read -r df tag ctx <<<"$spec"
    if docker image inspect "$tag" >/dev/null 2>&1; then echo "[skip] $tag exists"; continue; fi
    free="$(win_free_gb)"
    if [ -n "$free" ] && [ "$free" -lt "$MIN_FREE_GB" ]; then
      echo "[stop] only ${free}GB free on C: (< ${MIN_FREE_GB}GB) before building $tag"; exit 3
    fi
    log="$LOGDIR/${tag//[:\/]/_}.log"
    echo "[build] $tag  (docker/$df, context $ctx, C: free ${free:-?}GB)  log: $log"
    start=$(date +%s)
    if docker build -f "docker/$df" -t "$tag" "$ctx" >"$log" 2>&1; then
      echo "[ok]    $tag in $(( $(date +%s) - start ))s"
    else
      echo "[FAIL]  $tag — see $log (last lines below)"; tail -20 "$log"; exit 4
    fi
  done
done
docker builder prune -f >/dev/null 2>&1 || true
echo; docker images --format '{{.Repository}}:{{.Tag}}  {{.Size}}' | grep ctfagent | sort
echo "C: free now: $(win_free_gb)GB"
