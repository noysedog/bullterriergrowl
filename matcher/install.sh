#!/bin/bash
# install.sh — M4: package matcher + config esempio + unit systemd + timer.
# Richiede M2 (events.db, iocs.db, utente audapp) e, consigliato, M3 (iocs.db popolato).
# Esegui come root: sudo ./install.sh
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
[ "$EUID" -eq 0 ] || [ "$DRY" -eq 1 ] || { echo "sudo richiesto" >&2; exit 1; }

SRC="$(cd "$(dirname "$0")" && pwd)"
SHARE=/usr/local/share/auditd-applet
CONF=/etc/auditd-applet

if ! id audapp >/dev/null 2>&1; then
  echo "ERRORE: utente 'audapp' assente. Installa prima M2." >&2; exit 1
fi
if [ ! -d "$SHARE" ]; then
  echo "ERRORE: $SHARE assente. Installa prima M2." >&2; exit 1
fi

echo "== 1) copia package matcher =="
run install -d -m 0755 -o root -g root "$SHARE/auditd_ioc_matcher"
for f in __init__.py config.py severity.py matcher.py snapshot.py cli.py; do
  run install -m 0644 -o root -g root "$SRC/auditd_ioc_matcher/$f" "$SHARE/auditd_ioc_matcher/$f"
done

echo "== 2) config esempio (non sovrascrive se già presente) =="
run install -d -m 0750 -o root -g audapp "$CONF"
for f in allowlist.conf response.conf; do
  if [ ! -f "$CONF/$f" ]; then
    run install -m 0640 -o root -g audapp "$SRC/config/$f" "$CONF/$f"
  else
    echo "  $CONF/$f già presente: non toccato"
  fi
done

echo "== 3) unit systemd =="
for u in audapp-matcher.service audapp-matcher.timer; do
  run install -m 0644 -o root -g root "$SRC/systemd/$u" "/etc/systemd/system/$u"
done
run systemctl daemon-reload

# /run/auditd-applet: creata ad ogni avvio del service da RuntimeDirectory=, ma per il primo
# run manuale (prima di enable --now) va creata ora. A reboot sparisce e il service la ricrea.
run install -d -m 0755 -o audapp -g audapp /run/auditd-applet

echo "== 4) primo run (self-test) =="
if [ "$DRY" -eq 0 ]; then
  if sudo -u audapp env PYTHONPATH="$SHARE" AUDAPP_DATA=/var/lib/auditd-applet \
       python3 -m auditd_ioc_matcher.cli run 2>&1 | head -20; then
    echo "  run ok"
  else
    echo "  ATTENZIONE: primo run fallito; controlla col comando a fine script"
  fi
fi

echo "== 5) abilita timer =="
run systemctl enable --now audapp-matcher.timer

echo
echo "Installazione M4 completata (dry=$DRY)."
echo "Status: sudo -u audapp env PYTHONPATH=$SHARE AUDAPP_DATA=/var/lib/auditd-applet \\"
echo "        python3 -m auditd_ioc_matcher.cli run"
echo "Snapshot: cat /run/auditd-applet/snapshot.json | python3 -m json.tool   # world-readable"
echo "Alerts log: sudo tail /var/lib/auditd-applet/alerts.jsonl               # protetto"
echo
echo "Test con IOC fittizio (NON toccare dati reali):"
echo "  sudo -u audapp env PYTHONPATH=$SHARE AUDAPP_DATA=/var/lib/auditd-applet \\"
echo "       python3 -m auditd_ioc_matcher.cli test-ioc --type ip --value 198.51.100.77"
