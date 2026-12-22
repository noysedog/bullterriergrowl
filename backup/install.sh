#!/bin/bash
# install.sh — M6: package backup, directory /var/backups/auditd-applet, unit systemd + timer.
# Richiede M2 (utente audapp, /var/lib/auditd-applet). Sudo required.
set -euo pipefail
unset BASH_ENV ENV
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

DRY=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    -h|--help) sed -n '2,4p' "$0"; exit 0 ;;
    *) echo "argomento sconosciuto: $a" >&2; exit 2 ;;
  esac
done
run() { if [ "$DRY" -eq 1 ]; then printf '[dry] %s\n' "$*"; else "$@"; fi; }
[ "$EUID" -eq 0 ] || [ "$DRY" -eq 1 ] || { echo "sudo richiesto" >&2; exit 1; }

SRC="$(cd "$(dirname "$0")" && pwd)"
SHARE=/usr/local/share/auditd-applet
BACKUP_DIR=/var/backups/auditd-applet

if ! id audapp >/dev/null 2>&1; then
  echo "ERRORE: utente 'audapp' assente. Installa prima M2." >&2; exit 1
fi

echo "== 1) copia package backup =="
run install -d -m 0755 -o root -g root "$SHARE/auditd_ioc_backup"
for f in __init__.py backup.py restore.py jsonl_rotate.py journal_tail.py cli.py; do
  run install -m 0644 -o root -g root "$SRC/auditd_ioc_backup/$f" "$SHARE/auditd_ioc_backup/$f"
done

echo "== 2) directory backup =="
run install -d -m 0700 -o audapp -g audapp "$BACKUP_DIR"

echo "== 3) unit systemd =="
for u in audapp-backup.service audapp-backup.timer \
         audapp-journal-tail.service audapp-journal-tail.timer; do
  run install -m 0644 -o root -g root "$SRC/systemd/$u" "/etc/systemd/system/$u"
done
run systemctl daemon-reload

echo "== 4) primo backup di prova =="
if [ "$DRY" -eq 0 ]; then
  if sudo -u audapp env PYTHONPATH="$SHARE" AUDAPP_DATA=/var/lib/auditd-applet \
       AUDAPP_BACKUP_DIR="$BACKUP_DIR" \
       python3 -m auditd_ioc_backup.cli run 2>&1 | head -5; then
    echo "  backup ok"
  else
    echo "  ATTENZIONE: primo backup fallito; usa i comandi a fine script"
  fi
fi

echo "== 5) abilita timer =="
run systemctl enable --now audapp-backup.timer audapp-journal-tail.timer

echo
echo "Installazione M6 completata (dry=$DRY)."
echo "Verifica:   sudo -u audapp env PYTHONPATH=$SHARE AUDAPP_DATA=/var/lib/auditd-applet AUDAPP_BACKUP_DIR=$BACKUP_DIR \\"
echo "            python3 -m auditd_ioc_backup.cli verify"
echo "Backups:    sudo ls -la $BACKUP_DIR"
echo "Alerts journal: journalctl SYSLOG_IDENTIFIER=audapp-alert -n 20 --no-pager"
echo
echo "Restore (richiede conferma --yes):"
echo "  sudo -u audapp env PYTHONPATH=$SHARE AUDAPP_DATA=/var/lib/auditd-applet AUDAPP_BACKUP_DIR=$BACKUP_DIR \\"
echo "       python3 -m auditd_ioc_backup.cli restore --yes"
