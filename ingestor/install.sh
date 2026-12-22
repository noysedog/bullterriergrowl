#!/bin/bash
# install.sh — installa M2: utente di sistema, package Python, cli, unit systemd + timer.
# Richiede che M1 sia già installato (per /var/log/ulog/audapp.json e dnsmasq log-queries).
# Esegui come root: sudo ./install.sh
# Flag: --dry-run   stampa i comandi senza eseguirli.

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

SRC="$(cd "$(dirname "$0")" && pwd)"
SHARE=/usr/local/share/auditd-applet
DATA=/var/lib/auditd-applet

echo "== 1) utente di sistema =="
if ! id audapp >/dev/null 2>&1; then
  run useradd --system --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin \
             --comment "auditd-applet ingestor" audapp
fi
# Il servizio ingestor (non-audit) legge /var/log/ulog/audapp.json (gruppo adm per logrotate copytruncate).
# Niente: il GROUP del processo è adm per lettura; l'utente audapp resta nel suo gruppo primario.

echo "== 2) copia sorgenti Python =="
run install -d -m 0755 -o root -g root "$SHARE"
run install -d -m 0755 -o root -g root "$SHARE/auditd_ioc" "$SHARE/auditd_ioc/sources"
for f in __init__.py schema.py db.py cursors.py exec_hash.py retention.py cli.py; do
  run install -m 0644 -o root -g root "$SRC/auditd_ioc/$f" "$SHARE/auditd_ioc/$f"
done
for f in __init__.py nflog_json.py dns_journal.py auditd_tail.py; do
  run install -m 0644 -o root -g root "$SRC/auditd_ioc/sources/$f" "$SHARE/auditd_ioc/sources/$f"
done
# M2 riusa auditlib.py dall'applet originale
if [ -f "$SRC/../auditlib.py" ]; then
  run install -m 0644 -o root -g root "$SRC/../auditlib.py" "$SHARE/auditlib.py"
else
  echo "ATTENZIONE: auditlib.py non trovato in $(dirname "$SRC"). L'ingestor audit NON funzionerà."
fi

echo "== 3) directory dati =="
run install -d -m 0750 -o audapp -g audapp "$DATA"

echo "== 4) unit systemd =="
for u in audapp-ingest.service audapp-ingest.timer \
         audapp-ingest-audit.service audapp-ingest-audit.timer \
         audapp-retention.service audapp-retention.timer; do
  run install -m 0644 -o root -g root "$SRC/systemd/$u" "/etc/systemd/system/$u"
done
run systemctl daemon-reload

echo "== 5) init schemi =="
# sudo NON propaga PYTHONPATH/AUDAPP_DATA per default: usiamo `env` DENTRO sudo.
if [ "$DRY" -eq 0 ]; then
  sudo -u audapp env PYTHONPATH="$SHARE" AUDAPP_DATA="$DATA" \
    python3 -m auditd_ioc.cli init
  chown -R audapp:audapp "$DATA"
  chmod 0640 "$DATA"/*.db 2>/dev/null || true
fi

echo "== 6) abilita timer =="
run systemctl enable --now audapp-ingest.timer audapp-ingest-audit.timer audapp-retention.timer

echo
echo "Installazione M2 completata (dry=$DRY)."
echo "Check:  sudo -u audapp PYTHONPATH=$SHARE AUDAPP_DATA=$DATA python3 -m auditd_ioc.cli status"
echo "Logs:   journalctl -u audapp-ingest.service -n 50"
