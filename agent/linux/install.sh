#!/bin/sh
# Install NetInventory agent on Linux (systemd timer, or cron as fallback). Run as root.
#   sudo ./install.sh http://192.168.1.10:8080 TOKEN
set -e
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }
[ -n "$2" ] || { echo "usage: $0 SERVER_URL TOKEN"; exit 1; }
command -v python3 >/dev/null || { echo "python3 is required"; exit 1; }
DIR=$(cd "$(dirname "$0")" && pwd)
install -m 755 "$DIR/netinventory-agent.py" /usr/local/bin/netinventory-agent
mkdir -p /etc/netinventory && chmod 700 /etc/netinventory
printf '{"server": "%s", "token": "%s"}\n' "$1" "$2" > /etc/netinventory/config.json
chmod 600 /etc/netinventory/config.json
if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
  cat > /etc/systemd/system/netinventory-agent.service <<UNIT
[Unit]
Description=NetInventory agent report
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/bin/netinventory-agent
UNIT
  cat > /etc/systemd/system/netinventory-agent.timer <<UNIT
[Unit]
Description=Run NetInventory agent every 4 hours
[Timer]
OnBootSec=5min
OnUnitActiveSec=4h
Persistent=true
[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now netinventory-agent.timer
else
  echo "0 */4 * * * root /usr/local/bin/netinventory-agent >/dev/null 2>&1" > /etc/cron.d/netinventory-agent
  echo "@reboot root sleep 300; /usr/local/bin/netinventory-agent >/dev/null 2>&1" >> /etc/cron.d/netinventory-agent
fi
/usr/local/bin/netinventory-agent
echo "NetInventory agent installed."
