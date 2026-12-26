# CLAUDE.md

Cinnamon applet + systemd pipeline (M1→M6) for local auditd + abuse.ch IOC matching.
Public repo: `noysedog/bullterriergrowl` (MIT, v0.1.0+). Full install and architecture in `README.md`.

## Fatti non ovvi dal codice

- **ResilientX è legacy**: `docs/M0-analisi.md` ne parla, ma la loro API non espone IOC. M3 usa **abuse.ch** (URLhaus/ThreatFox/Feodo). Non riattivare ResilientX senza leggere §3 di M0.
- **`docs/` è gitignored**: ospita segreti locali (`docs/api.key`, formato `<provider>: <key>` per riga). Non committarlo mai; non aggiungere nulla di non-segreto lì dentro o lo perderai.
- **La chiave usata a runtime è `/etc/auditd-applet/ioc-source.conf`** (0640 root:audapp), scritta dall'installer. Dopo `install-all.sh`, modifiche a `docs/api.key` non hanno effetto finché non reinstalli o non editi direttamente il file di `/etc/`.
- **`/run/auditd-applet/snapshot.json` è il contratto UI** (world-readable 0644). Qualsiasi cambio di schema è un break per l'applet — aggiungi un campo `snapshot_version` prima di modificarlo.
- **Utente `audapp`** possiede dati/servizi; solo `audapp-ioc-sync.service` ha egress di rete. L'applet gira come utente desktop e non vede mai la API key.

## Comandi non ovvi

- `./scripts/test-all.sh` — 48 test unitari (ingestor/ioc-sync/matcher/backup), nessun sudo.
- `sudo ./install-all.sh --dry-run` — rivedi cosa farebbe prima dell'install reale.
- `sudo ./install-all.sh --only m4` / `--skip m3` — reinstalla singole milestone.
- `install-root.sh` è **opzionale** (legacy audit-viewer-helper + regola sudoers); M1→M6 non lo richiedono.

## Convenzioni commit

- Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`), vedi CHANGELOG.
- Trailer `Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>` sui commit fatti con Claude.
- PR al tag più recente → bump SemVer in `CHANGELOG.md` prima del tag `vX.Y.Z` + `gh release create`.

## Roadmap aperta (issue GitHub)

- #1 portabilità altri DE/WM + distro (contratto snapshot è già pronto)
- #2 SBOM scan con CVE/KEV via ResilientX (modulo opt-in, invia dati locali)
- #3 MCP server locale per response sui processi (threat model da rivedere prima)
