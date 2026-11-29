#!/usr/bin/env bash
# Phase-1 bootstrap of the LG gram practice machine (see docs/GRAM_SETUP.md).
# Run ONCE as root from Windows PowerShell:
#   wsl -u root -- bash /home/<user>/ctf_agent_v3/ops/gram/01_bootstrap.sh <user>
# Idempotent: re-running skips what is already done. Never deletes user data.
set -euo pipefail
U="${1:-inwoo}"
H="/home/$U"
log() { printf '\n[bootstrap] %s\n' "$*"; }

log "1/6 quarantine the earlier GPT-built ~/ctf-agent (rename only, never delete)"
if [ -d "$H/ctf-agent" ] && [ ! -e "$H/ctf-agent.gpt-draft" ]; then
  echo "processes still referencing it:"; pgrep -af "ctf-agent" || echo "  (none)"
  pkill -f "$H/ctf-agent/" || true
  mv "$H/ctf-agent" "$H/ctf-agent.gpt-draft"
  echo "renamed -> $H/ctf-agent.gpt-draft"
else
  echo "nothing to do"
fi
echo "crontab of $U:"; crontab -l -u "$U" 2>/dev/null || echo "  (none)"

log "2/6 base tools"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q git python3 python3-venv python3-pip build-essential \
  curl jq unzip ripgrep tmux ca-certificates gnupg

log "3/6 /etc/wsl.conf: enable systemd (needed for the Docker service)"
touch /etc/wsl.conf
if ! grep -q '^\[boot\]' /etc/wsl.conf; then
  printf '\n[boot]\nsystemd=true\n' >> /etc/wsl.conf
elif ! grep -q '^systemd=true' /etc/wsl.conf; then
  sed -i '/^\[boot\]/a systemd=true' /etc/wsl.conf
fi
cat /etc/wsl.conf

log "4/6 Docker Engine from Docker's official apt repo (not Docker Desktop)"
if ! command -v docker >/dev/null 2>&1; then
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  CODENAME="$(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")"
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $CODENAME stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -q
  apt-get install -y -q docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
docker --version
# The harness runs `docker` as the normal user. Membership in the docker group is
# root-equivalent on this distro; accepted by the owner for this single-user machine.
usermod -aG docker "$U"
systemctl enable docker >/dev/null 2>&1 || echo "(systemd not active yet — Docker starts after 'wsl --shutdown')"

log "5/6 Windows-side %UserProfile%\\.wslconfig (WSL memory/CPU/swap limits)"
WINPROFILE="$(cmd.exe /c 'echo %USERPROFILE%' 2>/dev/null | tr -d '\r')"
if [ -n "$WINPROFILE" ]; then
  CFG="$(wslpath "$WINPROFILE")/.wslconfig"
  if [ -f "$CFG" ] && ! grep -q 'ctf_agent_v3' "$CFG"; then
    cp "$CFG" "$CFG.bak-$(date +%Y%m%d%H%M%S)"; echo "backed up existing .wslconfig"
  fi
  cat > "$CFG" <<'EOF'
# written by ctf_agent_v3/ops/gram/01_bootstrap.sh — starting values, tune after measuring
[wsl2]
memory=10GB
processors=10
swap=8GB

[experimental]
autoMemoryReclaim=gradual
sparseVhd=true
EOF
  echo "wrote $CFG"
else
  echo "could not resolve %USERPROFILE% — create .wslconfig by hand (see docs/GRAM_SETUP.md)"
fi

log "6/6 things for the owner to review (read-only)"
if [ -f "$H/.claude/settings.json" ]; then
  echo "$H/.claude/settings.json top-level keys:"; jq -r 'keys[]' "$H/.claude/settings.json" | sed 's/^/  /'
  jq '{statusLine, hooks: (.hooks // {} | keys), mcpServers: (.mcpServers // {} | keys)}' "$H/.claude/settings.json" || true
else
  echo "no $H/.claude/settings.json"
fi
echo "Windows scheduled tasks mentioning ctf / wsl / claude:"
schtasks.exe /query /fo csv 2>/dev/null | tr -d '\r' | grep -iE 'ctf|wsl|claude' || echo "  (none)"

log "done. Next (from PowerShell): wsl --shutdown   then reopen and run 02_build_images.sh"
