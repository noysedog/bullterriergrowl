#!/bin/bash
# uninstall.sh — rollback M4. Non tocca events.db/iocs.db/chiavi.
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

run systemctl disable --now audapp-matcher.timer || true
run rm -f /etc/systemd/system/audapp-matcher.service /etc/systemd/system/audapp-matcher.timer
run systemctl daemon-reload
run rm -rf /usr/local/share/auditd-applet/auditd_ioc_matcher
run rm -rf /run/auditd-applet
# lasciamo /etc/auditd-applet/{allowlist,response}.conf: contengono scelte umane
echo "Rollback M4 completato (dry=$DRY). allowlist.conf/response.conf preservati."
