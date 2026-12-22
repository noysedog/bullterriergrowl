#!/bin/bash
# uninstall.sh — rollback M6. I backup in /var/backups/auditd-applet NON vengono cancellati di default.
# Flag: --dry-run     --purge-backups  elimina anche i .db.gz
set -euo pipefail
unset BASH_ENV ENV
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

DRY=0; PURGE=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    --purge-backups) PURGE=1 ;;
    -h|--help) sed -n '2,4p' "$0"; exit 0 ;;
    *) echo "argomento sconosciuto: $a" >&2; exit 2 ;;
  esac
done
run() { if [ "$DRY" -eq 1 ]; then printf '[dry] %s\n' "$*"; else "$@"; fi; }
[ "$EUID" -eq 0 ] || [ "$DRY" -eq 1 ] || { echo "sudo richiesto" >&2; exit 1; }

for u in audapp-backup.timer audapp-journal-tail.timer; do
  run systemctl disable --now "$u" || true
done
for u in audapp-backup.service audapp-backup.timer \
         audapp-journal-tail.service audapp-journal-tail.timer; do
  run rm -f "/etc/systemd/system/$u"
done
run systemctl daemon-reload
run rm -rf /usr/local/share/auditd-applet/auditd_ioc_backup
if [ "$PURGE" -eq 1 ]; then
  run rm -rf /var/backups/auditd-applet
  echo "Backup cancellati."
else
  echo "Backup preservati in /var/backups/auditd-applet (usa --purge-backups per cancellarli)."
fi
