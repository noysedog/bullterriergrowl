#!/bin/bash
# remove-rules.sh — rimuove le catene AUDAPP_* e gli ipset.
# Lascia intatte tutte le regole dell'utente. Idempotente.
# Flag: --dry-run  stampa i comandi senza eseguirli.
set -euo pipefail
unset BASH_ENV ENV
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

DRY=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    -h|--help) sed -n '2,5p' "$0"; exit 0 ;;
    *) echo "argomento sconosciuto: $a" >&2; exit 2 ;;
  esac
done
run() { if [ "$DRY" -eq 1 ]; then printf '[dry] %s\n' "$*"; else "$@"; fi; }
if [ "$EUID" -ne 0 ] && [ "$DRY" -eq 0 ]; then
  echo "Serve root (sudo). Usa --dry-run per vedere i comandi senza eseguirli." >&2
  exit 1
fi

for ipt in iptables ip6tables; do
  for pc in INPUT OUTPUT; do
    # rimuove ripetutamente finché la regola corrispondente esiste (-D dà 1 quando non c'è più)
    for chain in AUDAPP_BLOCK AUDAPP_OUT AUDAPP_IN; do
      while $ipt -C "$pc" -j "$chain" 2>/dev/null; do run $ipt -D "$pc" -j "$chain"; done
      while $ipt -C "$pc" -m conntrack --ctstate NEW -j "$chain" 2>/dev/null; do
        run $ipt -D "$pc" -m conntrack --ctstate NEW -j "$chain"
      done
    done
  done
  # svuota e cancella le catene (solo se esistono)
  for chain in AUDAPP_BLOCK AUDAPP_OUT AUDAPP_IN; do
    if $ipt -n -L "$chain" >/dev/null 2>&1; then
      run $ipt -F "$chain"
      run $ipt -X "$chain"
    fi
  done
done

for s in audapp_block4 audapp_block6; do
  if ipset list -n 2>/dev/null | grep -qx "$s"; then
    run ipset destroy "$s"
  fi
done

echo "remove-rules: OK (dry=$DRY)"
