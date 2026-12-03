#!/bin/sh
set -e
systemctl disable --now netinventory-agent.timer 2>/dev/null || true
rm -f /etc/systemd/system/netinventory-agent.service /etc/systemd/system/netinventory-agent.timer /etc/cron.d/netinventory-agent
rm -rf /etc/netinventory /usr/local/bin/netinventory-agent
systemctl daemon-reload 2>/dev/null || true
echo "NetInventory agent removed."
