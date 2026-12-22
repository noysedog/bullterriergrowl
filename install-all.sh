#!/bin/bash
# install-all.sh — installa tutte le milestone in ordine: M1 (firewall logging + DNS) →
#                  M2 (ingestor + storage) → M3 (ioc-sync abuse.ch) → M4 (matcher + snapshot) →
#                  M6 (backup + restore + journal tail).
#
# M5 (applet Cinnamon) resta separato: lo installa l'UTENTE NORMALE con `./install.sh` (quello storico
# dell'applet), perché copia file in $HOME e non deve girare come root.
#
# Idempotente: ogni sub-installer è idempotente. Flag:
#   --dry-run       rivedi cosa farebbe, senza eseguire
#   --skip <name>   salta una milestone (ripetibile): --skip m3 --skip m6
#   --only <name>   esegui SOLO la milestone data (ripetibile): --only m4
set -euo pipefail
unset BASH_ENV ENV
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

DRY=0
SKIP=()
ONLY=()
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1; shift ;;
    --skip)    SKIP+=("$2"); shift 2 ;;
    --only)    ONLY+=("$2"); shift 2 ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "argomento sconosciuto: $1" >&2; exit 2 ;;
  esac
done
[ "$EUID" -eq 0 ] || [ "$DRY" -eq 1 ] || { echo "sudo richiesto" >&2; exit 1; }

SRC="$(cd "$(dirname "$0")" && pwd)"

wants() {
  local name="$1"
  # se --only è stato usato, deve matchare
  if [ "${#ONLY[@]}" -gt 0 ]; then
    for o in "${ONLY[@]}"; do [ "$o" = "$name" ] && return 0; done
    return 1
  fi
  # altrimenti, niente in --skip
  for s in "${SKIP[@]}"; do [ "$s" = "$name" ] && return 1; done
  return 0
}

run_milestone() {
  local name="$1" dir="$2"
  wants "$name" || { echo "----- $name: skip"; return 0; }
  echo
  echo "============================================================"
  echo " $name → $dir/install.sh"
  echo "============================================================"
  if [ "$DRY" -eq 1 ]; then
    "$SRC/$dir/install.sh" --dry-run
  else
    "$SRC/$dir/install.sh"
  fi
}

run_milestone "m1" "fw-logging"
run_milestone "m2" "ingestor"
run_milestone "m3" "ioc-sync"
run_milestone "m4" "matcher"
run_milestone "m6" "backup"

echo
echo "============================================================"
echo " Fatto."
echo " Per l'applet (M5) lancia COME UTENTE NORMALE: ./install.sh"
echo " Status complessivo: $SRC/scripts/status.sh"
echo "============================================================"
