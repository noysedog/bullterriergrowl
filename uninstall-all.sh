#!/bin/bash
# uninstall-all.sh — rollback completo nell'ordine inverso: M6 → M4 → M3 → M2 → M1.
# M5 (applet) resta: lo rimuovi manualmente dal pannello Cinnamon o con:
#   rm -rf ~/.local/share/cinnamon/applets/auditd-monitor@parrot ~/.local/share/audit-monitor
#
# Flag:
#   --dry-run              rivedi cosa farebbe
#   --purge-all            passa --purge-* a tutti i sub-uninstaller (dati, backup, chiavi)
set -euo pipefail
unset BASH_ENV ENV
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

DRY=0
PURGE=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    --purge-all) PURGE=1 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "argomento sconosciuto: $a" >&2; exit 2 ;;
  esac
done
[ "$EUID" -eq 0 ] || [ "$DRY" -eq 1 ] || { echo "sudo richiesto" >&2; exit 1; }

SRC="$(cd "$(dirname "$0")" && pwd)"

run_one() {
  local name="$1" dir="$2"; shift 2
  local extra=("$@")
  echo
  echo "============================================================"
  echo " $name → $dir/uninstall.sh ${extra[*]:-}"
  echo "============================================================"
  local args=()
  [ "$DRY" -eq 1 ] && args+=(--dry-run)
  args+=("${extra[@]}")
  "$SRC/$dir/uninstall.sh" "${args[@]}"
}

# ordine inverso delle dipendenze
if [ "$PURGE" -eq 1 ]; then
  run_one "m6" backup    --purge-backups
  run_one "m4" matcher
  run_one "m3" ioc-sync  --purge-conf
  run_one "m2" ingestor  --purge-data
  run_one "m1" fw-logging
else
  run_one "m6" backup
  run_one "m4" matcher
  run_one "m3" ioc-sync
  run_one "m2" ingestor
  run_one "m1" fw-logging
fi

echo
echo "Rollback completato (dry=$DRY, purge=$PURGE)."
echo "Applet (M5): rimuovilo dal pannello Cinnamon o:"
echo "  rm -rf ~/.local/share/cinnamon/applets/auditd-monitor@parrot ~/.local/share/audit-monitor"
