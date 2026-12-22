#!/bin/bash
# status.sh — panoramica dello stato del sistema auditd-applet.
# Esegui come utente normale (usa sudo dove serve).
set -euo pipefail
unset BASH_ENV ENV
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

echo "=== systemd units ==="
for u in audapp-firewall-log.service \
         audapp-ingest.timer audapp-ingest-audit.timer audapp-retention.timer \
         audapp-ioc-sync.timer \
         audapp-matcher.timer \
         audapp-backup.timer audapp-journal-tail.timer \
         ulogd2.service NetworkManager.service; do
  state=$(systemctl is-active "$u" 2>/dev/null || true)
  enabled=$(systemctl is-enabled "$u" 2>/dev/null || true)
  printf "  %-40s %-10s %-10s\n" "$u" "$state" "$enabled"
done

echo
echo "=== dati ==="
sudo ls -la /var/lib/auditd-applet 2>/dev/null | sed 's/^/  /' || true
echo
echo "=== snapshot (world-readable, nessun sudo) ==="
if [ -r /run/auditd-applet/snapshot.json ]; then
  python3 -c "
import json, sys, time
j = json.load(open('/run/auditd-applet/snapshot.json'))
print(f'  schema: {j.get(\"schema\")}')
print(f'  health: {j.get(\"health\")}')
print(f'  counts: {j.get(\"counts\")}')
print(f'  new_urgent: {j.get(\"new_urgent\")}')
last = j.get('last_ioc_sync') or 0
print(f'  last_ioc_sync: {time.strftime(\"%Y-%m-%d %H:%M:%S\", time.localtime(last)) if last else \"mai\"}')
last = j.get('last_match_run') or 0
print(f'  last_match_run: {time.strftime(\"%Y-%m-%d %H:%M:%S\", time.localtime(last)) if last else \"mai\"}')
print(f'  alerts: {len(j.get(\"alerts\", []))} (top {min(3, len(j.get(\"alerts\",[])))}):')
for a in j.get('alerts', [])[:3]:
    print(f'    - [{a[\"severity\"]}] {a[\"ioc\"][\"type\"]} {a[\"ioc\"][\"value\"]}  conf={a[\"ioc\"][\"confidence\"]}  n={a[\"count\"]}')
"
else
  echo "  snapshot assente o non leggibile"
fi

echo
echo "=== backups ==="
sudo ls -la /var/backups/auditd-applet 2>/dev/null | sed 's/^/  /' || true

echo
echo "=== journal recenti (ultimi 5 per unità critiche) ==="
for u in audapp-ingest audapp-ioc-sync audapp-matcher audapp-backup; do
  echo "  -- $u --"
  sudo journalctl -u "$u.service" -n 3 --no-pager -o short | sed 's/^/    /' || true
done

echo
echo "=== alerts su journal (tag audapp-alert) ==="
sudo journalctl SYSLOG_IDENTIFIER=audapp-alert -n 3 --no-pager -o short | sed 's/^/  /' || true
