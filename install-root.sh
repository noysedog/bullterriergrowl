#!/bin/bash
# Uso: sudo ./install-root.sh   (installa helper + regola sudoers ristretta per l'utente che ha lanciato sudo)
set -euo pipefail
[ "$EUID" -eq 0 ] || { echo "Esegui con sudo"; exit 1; }
U="${SUDO_USER:?lancia con sudo da utente normale}"
D="$(cd "$(dirname "$0")" && pwd)"
H=/usr/local/libexec/audit-viewer-helper

install -d -m 0755 -o root -g root /usr/local/libexec
# la catena di directory deve essere di root e non scrivibile da altri, altrimenti l'helper è sostituibile
for d in /usr /usr/local /usr/local/libexec; do
  if [ "$(stat -c %U "$d")" != root ] || [ -n "$(find "$d" -maxdepth 0 -perm /022)" ]; then
    echo "ERRORE: $d non è sicuro (proprietario o permessi): interrompo"; exit 1
  fi
done
install -m 0755 -o root -g root "$D/audit-viewer-helper" "$H"

# argomenti elencati ESPLICITAMENTE: sudo accetta solo queste forme esatte
T="$(mktemp)"
{
  echo -n "$U ALL=(root) NOPASSWD: "
  for r in recent this-hour today yesterday this-week this-month boot; do echo -n "$H events $r, "; done
  echo "$H rules, $H status"
} > "$T"
visudo -cf "$T"
install -m 0440 -o root -g root "$T" /etc/sudoers.d/audit-viewer
rm -f "$T"
echo "OK: helper installato per l'utente $U"
sudo -l -U "$U" | grep audit-viewer || true
