#!/bin/bash
# Uso (come utente normale): ./install.sh
set -euo pipefail
cd "$(dirname "$0")"
APP="$HOME/.local/share/audit-monitor"
APPLET="$HOME/.local/share/cinnamon/applets/auditd-monitor@parrot"
mkdir -p "$APP" "$APPLET"
install -m 0644 auditlib.py "$APP/"
install -m 0755 audit-dashboard.py "$APP/"
install -m 0644 applet/applet.js applet/metadata.json "$APPLET/"
python3 -c "import PyQt5" 2>/dev/null || echo "ATTENZIONE: manca PyQt5 -> sudo apt install python3-pyqt5"
echo "Installato. Ora: sudo ./install-root.sh, poi aggiungi l'applet 'Audit Monitor' dal pannello."
