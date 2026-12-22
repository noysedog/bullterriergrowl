#!/bin/bash
# uninstall.sh — rollback completo M1. Rimuove regole, catene, ipset, unit, config NM/dnsmasq, config ulogd2.
# Non disinstalla i pacchetti apt (ulogd2-json, ipset, dnsmasq-base) perché potrebbero essere usati da altro.
# NON cancella /var/log/ulog/ per preservare i log; eliminalo a mano se vuoi anche quelli.
# Flag: --dry-run

set -euo pipefail
unset BASH_ENV ENV
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

DRY=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) echo "argomento sconosciuto: $a" >&2; exit 2 ;;
  esac
done
run() { if [ "$DRY" -eq 1 ]; then printf '[dry] %s\n' "$*"; else "$@"; fi; }
[ "$EUID" -eq 0 ] || [ "$DRY" -eq 1 ] || { echo "Esegui con sudo (o --dry-run)" >&2; exit 1; }

echo "== 1) unit systemd =="
if systemctl list-unit-files 2>/dev/null | grep -q '^audapp-firewall-log.service'; then
  run systemctl disable --now audapp-firewall-log.service || true
  run rm -f /etc/systemd/system/audapp-firewall-log.service
  run systemctl daemon-reload
fi

echo "== 2) regole firewall e ipset =="
if [ -x /usr/local/libexec/auditd-applet/remove-rules.sh ]; then
  run /usr/local/libexec/auditd-applet/remove-rules.sh ${DRY:+--dry-run}
else
  # fallback locale
  run bash "$(dirname "$0")/remove-rules.sh" ${DRY:+--dry-run}
fi

echo "== 3) config NetworkManager + dnsmasq =="
run rm -f /etc/NetworkManager/conf.d/10-audapp-dns.conf
run rm -f /etc/NetworkManager/dnsmasq.d/audapp-log-queries.conf
run systemctl reload NetworkManager.service || true

echo "== 4) config ulogd2 =="
if [ -f /etc/ulogd.conf.pre-audapp ]; then
  run cp -a /etc/ulogd.conf.pre-audapp /etc/ulogd.conf
  run rm -f /etc/ulogd.conf.pre-audapp
fi
run systemctl restart ulogd2.service || true

echo "== 5) script e share =="
run rm -rf /usr/local/libexec/auditd-applet /usr/local/share/auditd-applet
run rm -f /etc/logrotate.d/audapp

echo
echo "Rollback M1 completato (dry=$DRY)."
echo "Log in /var/log/ulog/ NON cancellati. Per cancellarli: sudo rm -rf /var/log/ulog"
