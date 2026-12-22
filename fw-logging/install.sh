#!/bin/bash
# install.sh — installa M1: pacchetti, script delle regole, config ulogd2, dnsmasq via NM, unit systemd.
# Non altera `/etc/sysconfig/iptables` o salvataggi preesistenti.
# Esegui come root: `sudo ./install.sh`
# Flag: --dry-run  stampa i comandi senza eseguirli.
#       --no-apt   salta l'installazione dei pacchetti (utile per re-run).

set -euo pipefail
unset BASH_ENV ENV
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

DRY=0
DO_APT=1
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    --no-apt)  DO_APT=0 ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "argomento sconosciuto: $a" >&2; exit 2 ;;
  esac
done
run() { if [ "$DRY" -eq 1 ]; then printf '[dry] %s\n' "$*"; else "$@"; fi; }
[ "$EUID" -eq 0 ] || [ "$DRY" -eq 1 ] || { echo "Esegui con sudo (o --dry-run)" >&2; exit 1; }

SRC="$(cd "$(dirname "$0")" && pwd)"
LIBEXEC=/usr/local/libexec/auditd-applet
SHARE=/usr/local/share/auditd-applet
LOGDIR=/var/log/ulog

echo "== 1) pacchetti =="
if [ "$DO_APT" -eq 1 ]; then
  export DEBIAN_FRONTEND=noninteractive
  run apt-get update
  run apt-get install -y ulogd2-json ipset dnsmasq-base
else
  echo "(--no-apt): salto apt-get"
fi

echo "== 2) directory e script =="
run install -d -m 0755 -o root -g root "$LIBEXEC" "$SHARE" "$LOGDIR"
# catena di directory non-world-writable (coerente con install-root.sh esistente)
for d in /usr /usr/local /usr/local/libexec; do
  if [ "$(stat -c %U "$d" 2>/dev/null || echo root)" != root ] || [ -n "$(find "$d" -maxdepth 0 -perm /022 2>/dev/null)" ]; then
    echo "ERRORE: $d non è sicuro (proprietario o permessi): interrompo" >&2; exit 1
  fi
done
run install -m 0750 -o root -g root "$SRC/apply-rules.sh"  "$LIBEXEC/apply-rules.sh"
run install -m 0750 -o root -g root "$SRC/remove-rules.sh" "$LIBEXEC/remove-rules.sh"

echo "== 3) config ulogd2 =="
# backup non distruttivo del file originale
if [ -f /etc/ulogd.conf ] && [ ! -f /etc/ulogd.conf.pre-audapp ]; then
  run cp -a /etc/ulogd.conf /etc/ulogd.conf.pre-audapp
fi
run install -m 0644 -o root -g root "$SRC/ulogd.conf" /etc/ulogd.conf
run install -d -m 0750 -o root -g adm "$LOGDIR"
# logrotate
run install -m 0644 -o root -g root "$SRC/logrotate-audapp.conf" /etc/logrotate.d/audapp

echo "== 4) NetworkManager + dnsmasq =="
run install -d -m 0755 -o root -g root /etc/NetworkManager/conf.d /etc/NetworkManager/dnsmasq.d
run install -m 0644 -o root -g root "$SRC/nm-audapp-dns.conf"      /etc/NetworkManager/conf.d/10-audapp-dns.conf
run install -m 0644 -o root -g root "$SRC/dnsmasq-audapp.conf"     /etc/NetworkManager/dnsmasq.d/audapp-log-queries.conf

echo "== 5) systemd unit =="
run install -m 0644 -o root -g root "$SRC/systemd/audapp-firewall-log.service" /etc/systemd/system/audapp-firewall-log.service
run systemctl daemon-reload

echo "== 6) abilitazione e avvio =="
# unit delle regole: applica subito, idempotente
run systemctl enable --now audapp-firewall-log.service
# ulogd2: ricarica config
run systemctl enable ulogd2.service
run systemctl restart ulogd2.service
# NetworkManager: ricarica per far rileggere dns=dnsmasq
run systemctl reload NetworkManager.service

echo
echo "== 7) check post-install =="
if [ "$DRY" -eq 0 ]; then
  sleep 2
  "$LIBEXEC/apply-rules.sh" --check || true
  echo "-- ulogd2 status --"; systemctl --no-pager --lines=4 status ulogd2.service || true
  echo "-- NM DNS: /etc/resolv.conf dovrebbe puntare a 127.0.0.1 --"
  head -3 /etc/resolv.conf || true
  echo "-- test risoluzione DNS --"
  getent hosts example.com || echo "ATTENZIONE: risoluzione fallita, valutare rollback (uninstall.sh)"
  echo "-- test: una riga JSON NFLOG attesa in $LOGDIR/audapp.json entro ~5s --"
  (timeout 3 getent hosts 93.184.216.34 >/dev/null 2>&1 || true)
  sleep 2
  tail -n 2 "$LOGDIR/audapp.json" 2>/dev/null || echo "(ancora nessuna riga)"
fi

echo
echo "Installazione M1 completata (dry=$DRY)."
echo "Rollback: sudo $SRC/uninstall.sh"
