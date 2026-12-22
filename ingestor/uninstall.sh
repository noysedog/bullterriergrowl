#!/bin/bash
# uninstall.sh — rollback M2. Non cancella il database di default.
# Flag: --purge-data  cancella anche /var/lib/auditd-applet (perdi gli eventi).
set -euo pipefail
unset BASH_ENV ENV
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

DRY=0; PURGE=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    --purge-data) PURGE=1 ;;
    -h|--help) sed -n '2,4p' "$0"; exit 0 ;;
    *) echo "argomento sconosciuto: $a" >&2; exit 2 ;;
  esac
done
run() { if [ "$DRY" -eq 1 ]; then printf '[dry] %s\n' "$*"; else "$@"; fi; }
[ "$EUID" -eq 0 ] || [ "$DRY" -eq 1 ] || { echo "sudo richiesto" >&2; exit 1; }

for u in audapp-ingest.timer audapp-ingest-audit.timer audapp-retention.timer; do
  run systemctl disable --now "$u" || true
done
for u in audapp-ingest.service audapp-ingest.timer \
         audapp-ingest-audit.service audapp-ingest-audit.timer \
         audapp-retention.service audapp-retention.timer; do
  run rm -f "/etc/systemd/system/$u"
done
run systemctl daemon-reload

run rm -rf /usr/local/share/auditd-applet
if id audapp >/dev/null 2>&1; then
  run userdel audapp || true
fi
if [ "$PURGE" -eq 1 ]; then
  run rm -rf /var/lib/auditd-applet
  echo "Dati rimossi: /var/lib/auditd-applet"
else
  echo "Dati preservati in /var/lib/auditd-applet (usa --purge-data per rimuoverli)"
fi
echo "Rollback M2 completato (dry=$DRY)."
