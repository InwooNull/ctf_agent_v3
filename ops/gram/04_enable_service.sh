#!/usr/bin/env bash
# Install + start the practice lane as a systemd service, seed offline challenges,
# and add a Windows logon task that boots WSL so the service comes up after a
# reboot. Run as ROOT once (the service itself runs as <user>):
#   wsl -u root -- bash /home/<user>/ctf_agent_v3/ops/gram/04_enable_service.sh <user>
set -uo pipefail
U="${1:-inwoo}"
REPO="/home/$U/ctf_agent_v3"
log() { printf '\n[enable] %s\n' "$*"; }

command -v systemctl >/dev/null || { echo "systemd not active (set [boot] systemd=true, then 'wsl --shutdown')"; exit 1; }

log "1/5 seed offline challenges (as $U)"
su - "$U" -c "cd $REPO && git pull -q && python3 -m ops.seed_offline --n 6 || true"

log "2/5 install service unit"
sed "s/__USER__/$U/g" "$REPO/ops/gram/ctf-practice.service" > /etc/systemd/system/ctf-practice.service
systemctl daemon-reload
systemctl enable ctf-practice.service

log "3/5 start it"
systemctl restart ctf-practice.service
sleep 5
systemctl --no-pager --full status ctf-practice.service | head -15 || true

log "4/5 recent log"
journalctl -u ctf-practice.service --no-pager -n 20 2>/dev/null || \
  tail -n 20 "$REPO/store/practice/alerts.log" 2>/dev/null || echo "(no log yet)"

log "5/5 Windows logon keepalive (best effort; boots WSL so the service restarts after a reboot)"
WSLEXE="/mnt/c/Windows/System32/wsl.exe"
SCHT="/mnt/c/Windows/System32/schtasks.exe"
if [ -x "$SCHT" ]; then
  "$SCHT" /create /tn "ctf-practice-keepalive" /f /sc onlogon /rl limited \
    /tr "wsl.exe -d Ubuntu -u root -- systemctl start ctf-practice.service" 2>&1 | tr -d '\r' | head -3 \
    || echo "(could not create logon task — may need admin; service still autostarts when WSL boots)"
else
  echo "(schtasks not reachable from here)"
fi

echo
echo "[enable] done. Check later with:  wsl -u root -- systemctl status ctf-practice"
echo "[enable] stop with:               wsl -u root -- systemctl stop ctf-practice"
echo "[enable] status of the lane:      wsl -- bash -lc 'cd ~/ctf_agent_v3 && python3 -m ops.run_practice --status'"
