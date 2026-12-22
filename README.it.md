# bullterriergrowl

> English version: [README.md](README.md)


Applet Cinnamon che mostra eventi auditd ad alto impatto di sicurezza e, in una seconda sezione, alert
Threat Intel generati dal confronto locale fra traffico di rete/DNS/eseguibili e indicatori di
compromissione scaricati da **abuse.ch** (URLhaus, ThreatFox, Feodo Tracker).

Tutto il confronto con gli IOC avviene **in locale**. Nessun indirizzo, dominio o hash della tua macchina
viene mai inviato a servizi esterni: `ioc-sync` è l'unico modulo con accesso di rete e fa solo GET/POST
di download degli IOC pubblici.

## Architettura

```
auditd ───────────┐
ulogd2 (NFLOG) ───┤→ ingestor ─→ events.db ─┐
NM dnsmasq log ───┘                         │
                                            ├─→ matcher ─→ snapshot.json ─→ applet Cinnamon
abuse.ch (URLhaus/ThreatFox/Feodo) ─→ ioc-sync ─→ iocs.db ─┘       │                     │
                                                            └────→ alerts.jsonl + journal (SYSLOG_IDENTIFIER=audapp-alert)
backup daily ─→ /var/backups/auditd-applet/
```

- **Isolamento privilegi**: ogni servizio gira come utente `audapp` (eccetto l'ingestor auditd che
  richiede `CAP_DAC_READ_SEARCH` per leggere `/var/log/audit/audit.log`).
- **Rete**: solo `audapp-ioc-sync.service` ha `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`.
  Tutti gli altri hanno `AF_UNIX` soltanto.
- **Applet senza privilegi**: legge solo `/run/auditd-applet/snapshot.json` (world-readable 0644).

## Requisiti

- Parrot 7.4 / Debian 13 con Cinnamon 6.4+
- `iptables-nft`, `ip6tables`, `python3`, `systemd` ≥ 257
- Pacchetti apt installati dall'installer: `ulogd2-json`, `ipset`, `dnsmasq-base`
- NetworkManager per la gestione DNS
- Una chiave API **abuse.ch** (gratuita: <https://auth.abuse.ch/>)

## Installazione

### 1. Chiave API

Metti la chiave in `docs/api.key` nel formato:
```
abuse: <la-tua-chiave>
```
L'installer la copia in `/etc/auditd-applet/ioc-source.conf` con permessi `0640 root:audapp`.

### 2. Installazione completa (M1 → M6)

```bash
cd /path/to/bullterriergrowl
sudo ./install-all.sh --dry-run    # review completo
sudo ./install-all.sh              # installa tutto
```

L'installer esegue in ordine:
- **M1** `fw-logging/`: iptables NFLOG, ulogd2-json, dnsmasq+log-queries, unit systemd.
- **M2** `ingestor/`: schema SQLite, ingestor NFLOG/DNS/auditd, retention, timers.
- **M3** `ioc-sync/`: package sync, chiave `/etc/auditd-applet/`, timer 30 min.
- **M4** `matcher/`: matcher ATTACH-based, snapshot JSON atomico, timer 60 s.
- **M6** `backup/`: backup giornaliero events.db, rotate alerts.jsonl, journal-tail.

### 3. Applet Cinnamon (M5)

Come utente normale (NON root):
```bash
./install.sh   # copia applet in ~/.local/share/cinnamon/applets/
sudo ./install-root.sh    # helper sudo per il polling audit (legacy M0)
```
Aggiungi l'applet "Audit Monitor" dal pannello Cinnamon (`Alt+F2`, `r`, invio per ricaricare).

## Uso quotidiano

```bash
./scripts/status.sh                                 # panoramica completa
sudo ./scripts/security-check.sh                    # systemd-analyze security di tutti i service
sudo journalctl SYSLOG_IDENTIFIER=audapp-alert -n 20   # ultimi alert ridondati
cat /run/auditd-applet/snapshot.json | python3 -m json.tool
```

### Test con IOC fittizio

Verifica l'intera catena senza toccare dati reali:
```bash
sudo -u audapp env PYTHONPATH=/usr/local/share/auditd-applet AUDAPP_DATA=/var/lib/auditd-applet \
    python3 -m auditd_ioc_matcher.cli test-ioc --type ip --value 198.51.100.77
```
Entro ~1 s l'applet mostra un alert nuovo di gravità "alta".

### Backup e restore

```bash
# verifica ultimo backup:
sudo -u audapp env PYTHONPATH=/usr/local/share/auditd-applet AUDAPP_DATA=/var/lib/auditd-applet \
    AUDAPP_BACKUP_DIR=/var/backups/auditd-applet \
    python3 -m auditd_ioc_backup.cli verify

# restore (richiede --yes):
sudo -u audapp env PYTHONPATH=/usr/local/share/auditd-applet AUDAPP_DATA=/var/lib/auditd-applet \
    AUDAPP_BACKUP_DIR=/var/backups/auditd-applet \
    python3 -m auditd_ioc_backup.cli restore --yes
```

Il file corrotto diventa `events.db.corrupt-<ts>`, mai cancellato.

## Rimozione

```bash
sudo ./uninstall-all.sh              # rimuove tutti i servizi, preserva dati e backup
sudo ./uninstall-all.sh --purge-all  # cancella anche dati, chiavi, backup
```

Poi rimuovi l'applet dal pannello Cinnamon o:
```bash
rm -rf ~/.local/share/cinnamon/applets/auditd-monitor@parrot ~/.local/share/audit-monitor
```

## Test

```bash
./scripts/test-all.sh    # lancia tutte le suite unitarie (nessun sudo richiesto)
```

Totale attuale: **48 test** (ingestor 11, ioc-sync 14, matcher 14, backup 9).

## Documentazione per milestone

- `docs/Applet Auditd estensione Threat Intel — Specifica tecnica.md` — spec originale
- `docs/M0-analisi.md` — analisi dell'esistente, decisione IOC, ambiente
- `docs/M1-note.md` — logging di rete e DNS
- `docs/M2-note.md` — storage SQLite e ingestor
- `docs/M3-note.md` — sync IOC abuse.ch
- `docs/M3-fix-schema.md` — nota su fix sudo-env
- `docs/M4-note.md` — matcher e snapshot
- `docs/M5-note.md` — integrazione applet
- `docs/M6-note.md` — backup, restore, ridondanza journal

## Perimetro escluso (dalla spec originale)

- **Esecuzione del blocco** di IP/domini (predisposto in `response_actions.state='proposed'`, mai eseguito).
- Firewall diversi da iptables (interfaccia `FirewallBackend` predisposta).
- Match di URL completi (gli IOC URL di ThreatFox sono normalizzati a dominio).
- Supporto multi-macchina, Postgres/Mongo.
- Correlazione con dati CVE/KEV/EPSS di ResilientX (fuori perimetro — l'API di ResilientX non espone IOC;
  vedi `docs/M0-analisi.md` §3).
- Backup off-site.

## Troubleshooting

### L'applet mostra "Threat intel — snapshot non disponibile"
```bash
sudo systemctl status audapp-matcher.service
sudo systemctl start audapp-matcher.service
ls -la /run/auditd-applet/
```

### Sync IOC fallisce
```bash
sudo journalctl -u audapp-ioc-sync.service -n 30 --no-pager
# verifica che la chiave sia leggibile:
sudo -u audapp cat /etc/auditd-applet/ioc-source.conf | head -2
```

### Nessun evento di rete in events.db
```bash
sudo /usr/local/libexec/auditd-applet/apply-rules.sh --check
sudo tail /var/log/ulog/audapp.json
sudo systemctl status ulogd2.service
```

### DNS non risolve dopo l'install
```bash
head -5 /etc/resolv.conf     # deve mostrare "nameserver 127.0.0.1"
sudo systemctl status NetworkManager
# rollback DNS:
sudo rm /etc/NetworkManager/conf.d/10-audapp-dns.conf /etc/NetworkManager/dnsmasq.d/audapp-log-queries.conf
sudo systemctl reload NetworkManager
```

## Licenza

Rilasciato sotto licenza MIT — vedi [LICENSE](LICENSE).

**Nota sui dati di terzi**: i feed IOC scaricati da abuse.ch (URLhaus, ThreatFox, Feodo Tracker) sono
soggetti ai rispettivi termini d'uso. La tua chiave API abuse.ch non deve essere ridistribuita. Vedi
<https://abuse.ch/>.

## Contribuire

Vedi [CONTRIBUTING.md](CONTRIBUTING.md).
