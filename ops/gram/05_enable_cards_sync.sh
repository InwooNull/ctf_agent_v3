#!/usr/bin/env bash
# Install + enable the hourly experience-card sync timer. Run as ROOT once (the timer's
# service runs as <user>, mirroring ctf-practice):
#   wsl -u root -- bash /home/<user>/ctf_agent_v3/ops/gram/05_enable_cards_sync.sh <user>
set -uo pipefail
U="${1:-inwoo}"
REPO="/home/$U/ctf_agent_v3"
log() { printf '\n[cards-sync-enable] %s\n' "$*"; }

command -v systemctl >/dev/null || { echo "systemd not active"; exit 1; }

log "1/4 install unit + timer"
sed "s/__USER__/$U/g" "$REPO/ops/gram/ctf-cards-sync.service" > /etc/systemd/system/ctf-cards-sync.service
cp "$REPO/ops/gram/ctf-cards-sync.timer" /etc/systemd/system/ctf-cards-sync.timer
systemctl daemon-reload

log "2/4 enable + start timer"
systemctl enable --now ctf-cards-sync.timer

log "3/4 run one sync now (as $U) to prove the pipe"
systemctl start ctf-cards-sync.service || true
sleep 3
journalctl -u ctf-cards-sync.service --no-pager -n 12 2>/dev/null || true

log "4/4 next scheduled run"
systemctl list-timers ctf-cards-sync.timer --no-pager 2>/dev/null || true
echo
echo "[cards-sync-enable] done. stop with:  systemctl disable --now ctf-cards-sync.timer"
