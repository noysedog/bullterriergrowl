#!/bin/bash
# uninstall.sh — rollback M3. Rimuove unit, codice e file chiavi. iocs.db resta per M2.
# Flag: --dry-run
#       --purge-conf  cancella anche /etc/auditd-applet/ (incluse le chiavi)
set -euo pipefail
unset BASH_ENV ENV
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

DRY=0; PURGE=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    --purge-conf) PURGE=1 ;;
    -h|--help) sed -n '2,4p' "$0"; exit 0 ;;
    *) echo "argomento sconosciuto: $a" >&2; exit 2 ;;
  esac
done
run() { if [ "$DRY" -eq 1 ]; then printf '[dry] %s\n' "$*"; else "$@"; fi; }
[ "$EUID" -eq 0 ] || [ "$DRY" -eq 1 ] || { echo "sudo richiesto" >&2; exit 1; }

run systemctl disable --now audapp-ioc-sync.timer || true
run rm -f /etc/systemd/system/audapp-ioc-sync.service /etc/systemd/system/audapp-ioc-sync.timer
run systemctl daemon-reload

run rm -rf /usr/local/share/auditd-applet/auditd_ioc_sync

if [ "$PURGE" -eq 1 ]; then
  run rm -rf /etc/auditd-applet
  echo "Chiavi rimosse."
else
  echo "Chiavi preservate in /etc/auditd-applet (usa --purge-conf per rimuoverle)."
fi
echo "Rollback M3 completato (dry=$DRY). iocs.db NON toccato."
