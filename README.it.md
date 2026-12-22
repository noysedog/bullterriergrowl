# bullterriergrowl

[![Release](https://img.shields.io/github/v/release/noysedog/bullterriergrowl?sort=semver)](https://github.com/noysedog/bullterriergrowl/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Debian%2013%20%7C%20Parrot%207-informational)](#requisiti)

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

Il modulo IOC sync richiede una **Auth Key abuse.ch** gratuita per scaricare i feed
URLhaus, ThreatFox e Feodo Tracker.

**1a. Ottenere la chiave** (una tantum, ~2 minuti):

1. Vai su <https://auth.abuse.ch/> e registrati con la tua email.
2. Conferma la mail di attivazione.
3. Apri **"My Account" → "Auth-Key"** e copia la stringa esadecimale. È la tua chiave
   personale — trattala come una password, non committarla e non condividerla.

**1b. Mettere la chiave nel repository**:

Crea il file `docs/api.key` (la cartella `docs/` è già in `.gitignore`, quindi la chiave
non finirà mai in un commit) con questo formato esatto:

```
abuse: 1234567890abcdef1234567890abcdef1234567890abcdef
```

- Il prefisso `abuse:` è obbligatorio (futuri provider useranno il proprio prefisso).
- Una chiave per riga. Righe vuote e righe che iniziano con `#` sono ignorate.
- I permessi di `docs/api.key` non sono critici — l'installer scrive la copia di
  produzione con utente e mode corretti.

**1c. Cosa fa l'installer con la chiave**:

`install-all.sh` copia `docs/api.key` in `/etc/auditd-applet/ioc-source.conf` con
permessi `0640 root:audapp`. Da quel momento solo l'utente `audapp` (tramite
`audapp-ioc-sync.service`) e root possono leggerla.

**1d. Rotazione della chiave**:

Se devi ruotarla (es. sospetto leak):

```bash
# 1. revoca la vecchia chiave su https://auth.abuse.ch/ → "Auth-Key" → "Regenerate"
# 2. aggiorna il file locale
echo "abuse: <nuova-chiave>" | sudo tee /etc/auditd-applet/ioc-source.conf
sudo chown root:audapp /etc/auditd-applet/ioc-source.conf
sudo chmod 0640 /etc/auditd-applet/ioc-source.conf

# 3. forza un sync immediato per verificare
sudo systemctl start audapp-ioc-sync.service
sudo journalctl -u audapp-ioc-sync.service -n 20 --no-pager
```

**1e. Verifica che funzioni**:

```bash
# controlla che il file sia leggibile solo da root e audapp
sudo ls -l /etc/auditd-applet/ioc-source.conf
# -rw-r----- 1 root audapp 72 ... /etc/auditd-applet/ioc-source.conf

# forza un sync e guarda il journal
sudo systemctl start audapp-ioc-sync.service
sudo journalctl -u audapp-ioc-sync.service -n 20 --no-pager
# atteso: righe tipo "urlhaus: fetched N indicators", "threatfox: fetched N", "feodo: fetched N"
```

Se vedi `401 Unauthorized` la chiave è sbagliata o revocata. Se vedi `403 Forbidden`
probabilmente sei rate-limited; aspetta 15 minuti e riprova.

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
```

Aggiungi l'applet "Audit Monitor" dal pannello Cinnamon (`Alt+F2`, `r`, invio per ricaricare).

### 4. Regola sudoers per il poller audit legacy (opzionale)

L'applet mantiene anche un percorso legacy agli eventi auditd tramite
`audit-viewer-helper`, un piccolo helper root-owned che legge `/var/log/audit/audit.log`
per conto dell'utente desktop. Per usarlo, l'utente deve poter eseguire **solo** quello
con `sudo`, senza prompt di password.

`install-root.sh` lo configura in modo sicuro:

```bash
sudo ./install-root.sh
```

Cosa fa, passo per passo:

1. Verifica che `/usr`, `/usr/local` e `/usr/local/libexec` siano di `root` e non
   scrivibili da gruppo/mondo (si rifiuta di procedere altrimenti, per evitare
   sostituzione dell'helper).
2. Installa `audit-viewer-helper` in `/usr/local/libexec/audit-viewer-helper`
   (`root:root 0755`).
3. Crea `/etc/sudoers.d/audit-viewer` (`root:root 0440`) con un'**allow-list
   esplicita** di sub-comandi — nessun wildcard:
   ```
   <tuo-utente> ALL=(root) NOPASSWD: \
       /usr/local/libexec/audit-viewer-helper events recent, \
       /usr/local/libexec/audit-viewer-helper events this-hour, \
       /usr/local/libexec/audit-viewer-helper events today, \
       /usr/local/libexec/audit-viewer-helper events yesterday, \
       /usr/local/libexec/audit-viewer-helper events this-week, \
       /usr/local/libexec/audit-viewer-helper events this-month, \
       /usr/local/libexec/audit-viewer-helper events boot, \
       /usr/local/libexec/audit-viewer-helper rules, \
       /usr/local/libexec/audit-viewer-helper status
   ```
4. Esegue `visudo -cf` sul file generato **prima** di installarlo: un errore di
   sintassi non può bloccarti fuori da `sudo`.
5. Stampa le voci risultanti di `sudo -l` per il tuo utente per verifica.

I comandi concessi sono query read-only sul log e sulle regole auditd. **Non** permettono
di modificare auditd, eseguire codice arbitrario come root o aprire una shell. Se non ti
serve il poller legacy, salta questo step — la pipeline principale (M1→M6) non lo
richiede.

Per rimuovere la regola in seguito:
```bash
sudo rm /etc/sudoers.d/audit-viewer /usr/local/libexec/audit-viewer-helper
```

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

Se avevi installato la regola sudoers legacy con `install-root.sh`, rimuovila anche:
```bash
sudo rm /etc/sudoers.d/audit-viewer /usr/local/libexec/audit-viewer-helper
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
