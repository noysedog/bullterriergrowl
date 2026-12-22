#!/bin/bash
# security-check.sh — lancia `systemd-analyze security` su tutti i service dell'applicazione.
# Segnala le unit con score peggiore di SOGLIA (default 3.5 → "OK").
# Usage: sudo ./scripts/security-check.sh [SOGLIA]
set -euo pipefail
unset BASH_ENV ENV
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

THRESHOLD="${1:-3.5}"

UNITS=(
  audapp-firewall-log.service
  audapp-ingest.service
  audapp-ingest-audit.service
  audapp-retention.service
  audapp-ioc-sync.service
  audapp-matcher.service
  audapp-backup.service
  audapp-journal-tail.service
)

printf "%-40s %-6s %s\n" "UNIT" "SCORE" "ESITO"
printf "%-40s %-6s %s\n" "----" "-----" "-----"
worst=0
for u in "${UNITS[@]}"; do
  if ! systemctl cat "$u" >/dev/null 2>&1; then
    printf "%-40s %-6s %s\n" "$u" "-" "unit non installata"
    continue
  fi
  # systemd-analyze security stampa una tabella; il valore è tipo "Overall exposure level for ...: 2.3 OK"
  line=$(systemd-analyze security "$u" 2>/dev/null | tail -1 || echo "")
  score=$(printf '%s\n' "$line" | grep -oE '[0-9]+\.[0-9]+' | head -1 || echo "?")
  verdict="?"
  if [[ "$score" =~ ^[0-9]+\.[0-9]+$ ]]; then
    hi=$(awk -v a="$score" -v b="$THRESHOLD" 'BEGIN{print (a > b)}')
    if [ "$hi" = "1" ]; then
      verdict="SOPRA SOGLIA (${THRESHOLD})"
      worst=$(( worst > ${score%.*} ? worst : ${score%.*} ))
    else
      verdict="ok"
    fi
  fi
  printf "%-40s %-6s %s\n" "$u" "$score" "$verdict"
done

echo
echo "Legenda: più basso è meglio; 0.0 = unit ideale, 10 = nessun hardening."
echo "Soglia usata: $THRESHOLD (modifica con: $0 <soglia>)"
