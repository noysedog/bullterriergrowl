#!/bin/bash
# install.sh — installa M3: modulo sync, file chiavi, unit systemd + timer.
# Richiede M2 già installato (utente audapp, /var/lib/auditd-applet, iocs.db).
# Esegui come root: sudo ./install.sh [--key-file PATH]
# Flag: --dry-run              stampa i comandi senza eseguirli
#       --key-file PATH        file sorgente delle chiavi (default: cerca ../docs/api.key)
set -euo pipefail
unset BASH_ENV ENV
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

DRY=0
SRC_KEY=""
for ((i=1; i<=$#; i++)); do
  a="${!i}"
  case "$a" in
    --dry-run) DRY=1 ;;
    --key-file) i=$((i+1)); SRC_KEY="${!i:-}" ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) echo "argomento sconosciuto: $a" >&2; exit 2 ;;
  esac
done
run() { if [ "$DRY" -eq 1 ]; then printf '[dry] %s\n' "$*"; else "$@"; fi; }
[ "$EUID" -eq 0 ] || [ "$DRY" -eq 1 ] || { echo "sudo richiesto" >&2; exit 1; }

SRC="$(cd "$(dirname "$0")" && pwd)"
SHARE=/usr/local/share/auditd-applet
CONF_DIR=/etc/auditd-applet
KEY_DST="$CONF_DIR/ioc-source.conf"

# default: cerca la chiave in docs/api.key del repo
if [ -z "$SRC_KEY" ] && [ -f "$SRC/../docs/api.key" ]; then
  SRC_KEY="$SRC/../docs/api.key"
fi

# dipendenze di M2
if ! id audapp >/dev/null 2>&1; then
  echo "ERRORE: utente 'audapp' assente. Installa prima M2 (ingestor/install.sh)." >&2
  exit 1
fi
if [ ! -d "$SHARE" ]; then
  echo "ERRORE: $SHARE assente. Installa prima M2." >&2; exit 1
fi

echo "== 1) copia sorgenti Python =="
run install -d -m 0755 -o root -g root "$SHARE/auditd_ioc_sync" "$SHARE/auditd_ioc_sync/sources"
for f in __init__.py base.py http.py keys.py normalize.py storage.py sync.py cli.py; do
  run install -m 0644 -o root -g root "$SRC/auditd_ioc_sync/$f" "$SHARE/auditd_ioc_sync/$f"
done
for f in __init__.py urlhaus.py threatfox.py feodo.py; do
  run install -m 0644 -o root -g root "$SRC/auditd_ioc_sync/sources/$f" "$SHARE/auditd_ioc_sync/sources/$f"
done

echo "== 2) file chiavi =="
run install -d -m 0750 -o root -g audapp "$CONF_DIR"
if [ -n "$SRC_KEY" ] && [ -f "$SRC_KEY" ]; then
  if [ ! -f "$KEY_DST" ]; then
    run install -m 0640 -o root -g audapp "$SRC_KEY" "$KEY_DST"
    echo "  chiavi copiate da $SRC_KEY → $KEY_DST"
  else
    echo "  $KEY_DST già presente: NON sovrascritto"
  fi
else
  echo "  nessuna chiave fornita. Crea manualmente $KEY_DST con formato:"
  echo "    abuse: <api-key-abuse.ch>"
  echo "  poi: chmod 640 $KEY_DST; chown root:audapp $KEY_DST"
fi

echo "== 3) unit systemd =="
for u in audapp-ioc-sync.service audapp-ioc-sync.timer; do
  run install -m 0644 -o root -g root "$SRC/systemd/$u" "/etc/systemd/system/$u"
done
run systemctl daemon-reload

echo "== 4) primo sync di test =="
# sudo NON propaga PYTHONPATH/AUDAPP_* per default: le passiamo via `env` DENTRO sudo.
# Un fallimento qui NON blocca l'install: è un check diagnostico.
if [ "$DRY" -eq 0 ] && [ -f "$KEY_DST" ]; then
  if sudo -u audapp env PYTHONPATH="$SHARE" AUDAPP_DATA=/var/lib/auditd-applet \
       AUDAPP_IOC_KEY_FILE="$KEY_DST" \
       python3 -m auditd_ioc_sync.cli test-sources 2>&1 | head -20
  then
    echo "  test-sources ok"
  else
    echo "  ATTENZIONE: test-sources ha dato errore. Prosegui lo stesso; controlla con il comando a fine script."
  fi
fi

echo "== 5) abilita timer =="
run systemctl enable --now audapp-ioc-sync.timer

echo
echo "Installazione M3 completata (dry=$DRY)."
echo "Status:  sudo -u audapp PYTHONPATH=$SHARE AUDAPP_DATA=/var/lib/auditd-applet python3 -m auditd_ioc_sync.cli status"
echo "Log:     journalctl -u audapp-ioc-sync.service -n 50"
