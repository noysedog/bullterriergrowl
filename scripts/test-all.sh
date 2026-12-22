#!/bin/bash
# test-all.sh — lancia tutte le test suite delle milestone (utente normale, nessun sudo).
set -euo pipefail
unset BASH_ENV ENV
export PATH=/usr/bin:/bin

SRC="$(cd "$(dirname "$0")/.." && pwd)"

TOTAL=0
FAIL=0
for d in ingestor ioc-sync matcher backup; do
  if [ -d "$SRC/$d/tests" ]; then
    echo "============================================================"
    echo " $d/tests"
    echo "============================================================"
    cd "$SRC/$d"
    out=$(python3 -m unittest discover -s tests -t . 2>&1) || FAIL=$((FAIL+1))
    echo "$out" | tail -5
    # grep "Ran N tests"
    n=$(echo "$out" | grep -oE "Ran [0-9]+ tests" | grep -oE "[0-9]+" | head -1 || echo 0)
    TOTAL=$((TOTAL + n))
  fi
done

echo
echo "============================================================"
echo " RIEPILOGO: $TOTAL test totali, $FAIL suite fallite"
echo "============================================================"
exit $FAIL
