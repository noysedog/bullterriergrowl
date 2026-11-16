# Applet Auditd: estensione Threat Intel — Specifica tecnica

Data: 15 novembre 2026

Documento destinato a Claude Code. Stato: bozza rivista dopo il primo giro di verifica.

## Panoramica

L'applet Cinnamon esistente mostra gli eventi auditd a maggiore impatto di sicurezza. Questa estensione aggiunge una seconda fonte di eventi, i log di rete di iptables raccolti con NFLOG e ulogd2, li salva in un database SQLite locale insieme agli eventi auditd rilevanti, e li confronta con gli indicatori di compromissione (IOC) di ResilientX sincronizzati in locale. Un riscontro positivo genera un alert che l'applet segnala con cambio di icona e una sezione dedicata nel popup. Nella prima versione il sistema segnala soltanto; la struttura è predisposta per una risposta attiva, cioè il blocco in drop di IP e domini presenti negli IOC, che resta disattivata e viene implementata in una fase successiva.

Principio guida: il confronto con gli IOC avviene sempre in locale. Nessun indirizzo, dominio o hash della macchina viene inviato a servizi esterni.

## Moduli

| Modulo | Cosa fa |
| --- | --- |
| fw-logging | Installa in modo idempotente le catene iptables e ip6tables di logging via NFLOG, con limitazione per destinazione e rimozione pulita. |
| firewall-backend | Interfaccia unica verso il firewall (applica il logging, aggiunge e rimuove blocchi). Oggi solo iptables, altri firewall in futuro. |
| dns-resolver | Resolver locale con log delle query, gestito da NetworkManager, da cui si leggono i domini richiesti dal sistema. |
| ulogd2 | Riceve i pacchetti da NFLOG e li scrive in un file JSON, una riga per evento. |
| ingestor | Legge il JSON di ulogd2, le query DNS e gli eventi auditd, li normalizza e li scrive in SQLite. |
| ioc-sync | Scarica gli IOC da ResilientX, li normalizza e aggiorna la tabella locale rispettando rate limit e scadenze. |
| matcher | Confronta eventi nuovi e IOC, crea gli alert con gravità e deduplicazione, registra le azioni di risposta proposte, aggiorna lo snapshot per l'applet. |
| snapshot | File JSON scritto in modo atomico con conteggi per gravità e ultimi alert, unica interfaccia verso l'applet. |
| backup | Copia giornaliera verificata di events.db, controllo di integrità e ripristino guidato. |
| applet | Legge lo snapshot, mostra stato, alert e pallini di gravità. Nessun privilegio. |
| cli | Comando `auditd-ioc` per stato, interrogazioni sul database, sync manuale, test, backup e ripristino. |
| responder | Predisposto, non implementato nella prima versione: applicherebbe i blocchi approvati dalla policy con un utente separato. |

## Stack tecnologico

| Livello | Tecnologia |
| --- | --- |
| Logging di rete | iptables-nft con target NFLOG e modulo hashlimit, più ip6tables per IPv6 |
| Raccolta | ulogd2 con output JSON (pacchetto ulogd2-json, da verificare) |
| DNS | dnsmasq gestito da NetworkManager (`dns=dnsmasq`) con log delle query |
| Ingestor, sync, matcher, backup, cli | Python 3, solo libreria standard |
| Database | SQLite in modalità WAL: events.db (eventi, alert, azioni) e iocs.db (IOC ricostruibili) |
| Insiemi di blocco (predisposizione) | ipset di tipo hash:ip con timeout |
| Esecuzione | Unità systemd, service per l'ingestor e timer per sync, matcher e backup |
| Interfaccia | Applet Cinnamon esistente (GJS) |
| Scambio dati con l'applet | Snapshot JSON scritto con file temporaneo e rename |

## Architettura e flusso dati

auditd e iptables (NFLOG, ulogd2 JSON) alimentano l'ingestor, che scrive in SQLite. ioc-sync scrive la tabella degli IOC. Il matcher unisce eventi e IOC, scrive gli alert e rigenera lo snapshot. L'applet legge solo lo snapshot.

I componenti sono separati per privilegi: l'ingestor legge i log con un utente dedicato non privilegiato, ioc-sync è l'unico con accesso alla rete, il matcher non ha rete, l'applet non ha privilegi e non richiede sudoers. Tutto ciò che arriva dai log è dato non fidato: query SQL sempre parametrizzate, escape del markup nell'applet.

Il DNS passa da un resolver locale che registra le query: così si ottengono i domini richiesti dal sistema senza forzare /etc/resolv.conf, che NetworkManager e le VPN riscrivono (dettagli nella sezione Risoluzione DNS).

Il database è diviso in due file con domini di guasto separati: events.db contiene ciò che non si può ricostruire (eventi, alert, azioni), iocs.db solo dati rigenerabili dal sync. Il matcher li unisce con ATTACH.

## Modello dati (indicativo)

- `events` (events.db): ts, fonte (audit, net, dns), direzione, protocollo, indirizzo sorgente e destinazione, porta, interfaccia, prefisso della regola, processo e percorso eseguibile (se auditd), hash sha256 (se calcolato), dominio (se DNS), riga grezza. Vincolo di unicità sull'hash della riga grezza, per rendere idempotente la rilettura dei log.
- `alerts` (events.db): id, valore, tipo, classe e confidenza dell'IOC copiati al momento del match (l'alert resta leggibile anche se iocs.db viene ricostruito), evento di riferimento, gravità, primo e ultimo avvistamento, conteggio, stato. Deduplicazione per IOC, destinazione o processo e giorno.
- `response_actions` (events.db): alert, azione ipotizzata (drop di un IP, sinkhole di un dominio), obiettivo, durata, stato (proposed, approved, applied, expired, reverted), motivo. Nella prima versione contiene solo azioni `proposed`, mai applicate.
- `iocs` (iocs.db): valore normalizzato, tipo (ip, domain, hash), classe (malicious, anonymizer, suspicious), confidenza, numero di fonti, ultimo avvistamento, scadenza, data di sincronizzazione. Indice univoco su tipo e valore.
- `meta`: versione dello schema, ultimo sync riuscito, cursori di lettura dei log.

Retention predefinita: eventi 30 giorni, alert 180 giorni, entrambe configurabili. Database in `/var/lib/auditd-applet/`, configurazione in `/etc/auditd-applet/`.

## Regole di gravità (predefinite, configurabili)

- Alta: IOC di classe malicious, confidenza almeno 80 e almeno 2 fonti concordanti.
- Media: confidenza da 50 a 79, oppure una sola fonte.
- Bassa: classe suspicious o anonymizer, o confidenza sotto 50. Mostrata come "sospetto", mai come allarme.

Gli IOC scaduti non partecipano al match. L'indirizzo locale e i range privati non vengono mai considerati IOC.

## Regole iptables

Il logging usa catene dedicate e non modifica le regole preesistenti: si aggiungono solo i salti in testa a INPUT e OUTPUT. La sintassi va verificata in M1 con la versione di iptables installata.

```
# catene dedicate
iptables -N AUDAPP_BLOCK
iptables -N AUDAPP_OUT
iptables -N AUDAPP_IN

# AUDAPP_OUT: una riga di log per destinazione al minuto, escluse destinazioni locali e private
iptables -A AUDAPP_OUT -o lo -j RETURN
iptables -A AUDAPP_OUT -m addrtype --dst-type LOCAL,MULTICAST,BROADCAST -j RETURN
iptables -A AUDAPP_OUT -d 10.0.0.0/8 -j RETURN
iptables -A AUDAPP_OUT -d 172.16.0.0/12 -j RETURN
iptables -A AUDAPP_OUT -d 192.168.0.0/16 -j RETURN
iptables -A AUDAPP_OUT -d 169.254.0.0/16 -j RETURN
iptables -A AUDAPP_OUT -m hashlimit --hashlimit-name audapp_out --hashlimit-mode dstip \
  --hashlimit-upto 1/min --hashlimit-burst 1 --hashlimit-htable-max 65536 \
  -j NFLOG --nflog-group 31 --nflog-prefix "AUDAPP:OUT "

# AUDAPP_IN: stesso schema sulla sorgente
iptables -A AUDAPP_IN -i lo -j RETURN
iptables -A AUDAPP_IN -s 10.0.0.0/8 -j RETURN
iptables -A AUDAPP_IN -s 172.16.0.0/12 -j RETURN
iptables -A AUDAPP_IN -s 192.168.0.0/16 -j RETURN
iptables -A AUDAPP_IN -s 169.254.0.0/16 -j RETURN
iptables -A AUDAPP_IN -m hashlimit --hashlimit-name audapp_in --hashlimit-mode srcip \
  --hashlimit-upto 1/min --hashlimit-burst 1 --hashlimit-htable-max 65536 \
  -j NFLOG --nflog-group 31 --nflog-prefix "AUDAPP:IN "

# salti in testa alle catene (AUDAPP_BLOCK viene prima del logging)
iptables -I OUTPUT 1 -m conntrack --ctstate NEW -j AUDAPP_OUT
iptables -I OUTPUT 1 -j AUDAPP_BLOCK
iptables -I INPUT 1 -m conntrack --ctstate NEW -j AUDAPP_IN
iptables -I INPUT 1 -j AUDAPP_BLOCK
```

Per IPv6 si replicano le stesse catene con ip6tables ed esclusioni diverse (::1, fc00::/7, fe80::/10, ff00::/8).

- Si registrano le connessioni nuove (conntrack NEW) verso indirizzi pubblici in uscita e da indirizzi pubblici in ingresso, al massimo una riga al minuto per destinazione o sorgente. Per il confronto con gli IOC basta il primo contatto, e il limite tiene il volume gestibile anche durante scansioni.
- Non si registrano loopback, indirizzi privati e link-local, multicast, traffico già stabilito e traffico inoltrato (FORWARD, quindi container e VM).
- Gli ingressi si registrano prima della decisione del firewall, quindi compaiono anche i tentativi poi scartati dalla policy.
- Gruppo NFLOG 31 e prefissi `AUDAPP:` evitano conflitti con altri usi di NFLOG.
- M1 misura il comportamento sotto una scansione e decide se serve anche una valvola globale (`-m limit`), accettando che oltre soglia si perdano eventi.
- Le regole vengono applicate all'avvio da un'unità systemd, non salvate con iptables-save, per non toccare i salvataggi esistenti.

## Risoluzione DNS

Non si forza /etc/resolv.conf: NetworkManager e le VPN lo riscrivono, e molti strumenti di recon usano resolver propri. Si usa invece un resolver locale che registra le query e continua a rispettare i server DNS a monte di ogni connessione.

- NetworkManager in modalità `dns=dnsmasq` avvia un dnsmasq su 127.0.0.1 e lo indica in /etc/resolv.conf. Resta compatibile con VPN e DNS per connessione. M0 verifica che il sistema usi NetworkManager e che dnsmasq-base sia installabile.
- Un file in `/etc/NetworkManager/dnsmasq.d/` attiva `log-queries`; le righe finiscono nel journal e l'ingestor le legge da lì.
- Il log contiene dominio, tipo di record e client, non il processo che ha fatto la richiesta.
- Il traffico DNS verso altri resolver (`dig @server`, massdns, nmap con resolver propri) non viene bloccato né registrato come DNS: nessun vincolo viene imposto. La connessione resta visibile nei log di rete e viene confrontata per IP.
- DoH e DoT non sono visibili come DNS: per quelli resta il match per IP.
- Un IOC di tipo dominio fa match con il dominio esatto e con i suoi sottodomini.

## Sorgente IOC: stato di ResilientX

Verificato: né lo schema OpenAPI né il server MCP di ResilientX espongono IOC. I tool MCP sono `search_cves`, `get_cve`, `cpe_lookup` e `recent_kev`, tutti sui CVE, e il corpus threat-intel esiste solo nell'interfaccia web. Il server è ospitato su `https://community.resilientx.com/mcp` (Streamable HTTP, chiave come Bearer token); la stessa chiave vale per l'API JSON e si richiede a customers@resilientx.com.

- Si attende la risposta di ResilientX sulla disponibilità di un export o di un accesso agli IOC. Finché non arriva, la sorgente delle liste è un'altra, da scegliere prima di M3.
- L'interfaccia astratta di sorgente prevista in M3 serve a questo: ResilientX potrà essere aggiunto in seguito senza toccare il resto.
- Niente scraping dell'interfaccia web.
- Qualunque sorgente: chiave in un file leggibile solo da root e dall'unità ioc-sync, limiti rispettati, tipi e formati validati, nessun testo ricevuto eseguito o usato come comando.
- I dati CVE di ResilientX (KEV, EPSS, CPE) restano utili per una funzione futura, fuori perimetro.

## Backup e ripristino

Ciò che non si può ricostruire sono eventi e alert, non gli IOC, che si riscaricano. I due database hanno quindi trattamenti diversi.

- events.db: backup giornaliero con la API di backup di SQLite (copia coerente a database in uso), compresso, in `/var/backups/auditd-applet/` con permessi 0600, conservando 7 copie giornaliere e 4 settimanali. Ogni backup viene aperto e controllato con `PRAGMA integrity_check` prima di essere accettato: un backup non valido non sostituisce quelli buoni.
- iocs.db: nessun backup, si ricostruisce con il sync. L'ultima copia valida resta come cache finché il sync non riesce.
- Controllo all'avvio: l'ingestor esegue `PRAGMA quick_check` a ogni avvio e `integrity_check` completo una volta a settimana.
- In caso di corruzione i servizi si fermano in modo pulito, il file danneggiato viene rinominato `*.corrupt-<data>` e mai cancellato, si ripristina l'ultimo backup valido e i cursori di lettura tornano alla data del backup, così gli eventi successivi vengono riletti da ulogd2 e auditd dove i file esistono ancora. Gli inserimenti idempotenti evitano i duplicati. Lo snapshot segnala lo stato degradato all'applet.
- Ridondanza degli alert: ogni alert viene scritto anche in `alerts.jsonl` (solo aggiunta, con rotazione) e nel journal con un tag dedicato, così la traccia sopravvive a un database danneggiato.
- Protezione del disco: sotto una soglia di spazio libero (predefinita 10%) o oltre una dimensione massima di events.db (predefinita 2 GB) l'ingestor elimina prima gli eventi più vecchi e porta lo snapshot in stato degradato. Non si ferma mai in silenzio.
- `auditd-ioc backup verify` ripristina l'ultimo backup in una directory temporanea e lo controlla; `auditd-ioc restore` esegue il ripristino reale dopo conferma.

## Predisposizione per la risposta attiva

L'obiettivo è poter mettere in drop un IP o un dominio presente negli IOC, oltre alla segnalazione, senza ristrutturare il sistema. Nella prima versione si realizzano solo i punti di aggancio e nessuna azione viene applicata.

Realizzato nella prima versione:

- catena `AUDAPP_BLOCK` in testa a INPUT e OUTPUT, senza regole di drop, e ipset `audapp_block4` e `audapp_block6` (hash:ip con timeout), vuoti;
- tabella `response_actions`: il matcher registra le azioni che la policy proporrebbe, in stato `proposed`, senza eseguirle;
- file `/etc/auditd-applet/response.conf` con modo `off` (predefinito), `dry-run` (registra e mostra cosa farebbe) ed `enforce` (fase 2);
- interfaccia `FirewallBackend` con `block(ip, ttl)` e `unblock(ip)`: solo iptables è implementato, nftables, ufw e altri si aggiungono dopo.

Progettato per la fase 2:

- Un responder separato, con unità e utente propri e la sola capability CAP\_NET\_ADMIN, riceve le richieste da un socket unix e le convalida. Non esegue mai comandi ricevuti: sa solo aggiungere o togliere un indirizzo da un ipset, con durata massima.
- La policy fissa gravità e confidenza minime, i tipi ammessi (ip, dominio), la durata predefinita (24 ore, con rimozione automatica) e un numero massimo di blocchi all'ora come interruttore di sicurezza.
- Una lista di esclusione assoluta: gateway predefinito, server DNS configurati, endpoint VPN, indirizzi di ResilientX e del feed IOC, indirizzi privati e loopback. Un feed avvelenato non deve poter togliere la rete alla macchina. Va deciso anche come escludere i target di un engagement, perché un target presente negli IOC non deve interrompere il lavoro.
- Per i domini il blocco per IP è inaffidabile con CDN e IP condivisi, quindi i domini si bloccano con un sinkhole nel resolver locale, con la stessa lista di esclusione.
- Ogni azione lascia una riga di audit (cosa, perché, fino a quando), si annulla con `auditd-ioc unblock` e compare nell'applet.
- Prima di abilitare `enforce` la policy gira in `dry-run` per un periodo di osservazione.

## Milestone

Nessuna durata indicata: le milestone sono sequenziali e ognuna è verificabile da sola. Claude Code si ferma al termine di ciascuna e attende conferma.

### M0. Analisi dell'esistente

Obiettivo: capire il codice attuale prima di toccarlo.

Implementazione:

1. Leggere codice dell'applet, helper e relative regole sudoers, e le regole auditd con le loro key.
2. Riportare in un file di analisi come l'applet ottiene oggi gli eventi, quali parser esistono e cosa si può riusare.
3. Segnalare eventuali problemi di sicurezza dell'helper e del sudoers (escalation di privilegi) senza correggerli senza approvazione.
4. Verificare backend iptables (`iptables -V`), versioni di Python, systemd, ulogd2, ipset e dnsmasq-base disponibili, e se il sistema usa NetworkManager e quale componente scrive /etc/resolv.conf.
5. Riportare condizioni d'uso, formato, autenticazione e limiti della sorgente IOC scelta dall'utente (domanda aperta 1). Nessuna richiesta a ResilientX: API e MCP espongono solo CVE, già verificato.

Dipendenze: accesso al repository dell'applet.

Test: nessuno, solo lettura.

Accettazione: file di analisi consegnato, nessuna modifica al sistema.

### M1. Logging di rete e DNS

Obiettivo: eventi di rete e query DNS affidabili, senza alterare le regole esistenti del firewall.

Implementazione:

1. Creare uno script idempotente (controllo con `-C` prima di ogni inserimento) che costruisce le catene AUDAPP\_BLOCK, AUDAPP\_OUT e AUDAPP\_IN con le regole della sezione Regole iptables, per IPv4 e IPv6.
2. Inserire i salti in testa a INPUT e OUTPUT nell'ordine previsto e creare gli ipset vuoti `audapp_block4` e `audapp_block6`.
3. Provare il volume con una scansione nmap di una rete di laboratorio, verificare che il limite per destinazione lo tenga gestibile e decidere se serve una valvola globale.
4. Installare ulogd2 e configurarlo con output JSON sul gruppo NFLOG 31 verso `/var/log/ulog/`, con rotazione tramite logrotate. Verificare sintassi e nomi dei plugin nella documentazione installata.
5. Configurare NetworkManager con `dns=dnsmasq` e il file di dnsmasq per `log-queries`, verificando che VPN e DNS a monte continuino a funzionare. Prevedere il ripristino.
6. Unità systemd oneshot che applica le regole all'avvio, ordinata dopo NetworkManager, e script di rimozione che ripristina lo stato precedente.

Dipendenze: M0.

Test: connessione di prova verso un indirizzo in 203.0.113.0/24 (range di documentazione) con `curl --max-time 2` e verifica della riga JSON; più connessioni allo stesso indirizzo in un minuto che producono una sola riga; una query DNS di prova visibile nel journal; ripetizione dello script senza regole duplicate; rimozione e verifica.

Accettazione: ogni connessione verso un indirizzo pubblico compare nel JSON con timestamp, indirizzi, porte e prefisso, al massimo una volta al minuto per destinazione; le query DNS compaiono nel journal; le regole preesistenti restano identiche; la rimozione riporta firewall e DNS allo stato di partenza.

Deliverable: script di logging, configurazione ulogd2, configurazione DNS, unità systemd. Dipendenza per M2: formato del JSON e delle righe DNS fissato.

### M2. Storage e ingestor

Obiettivo: eventi normalizzati in SQLite.

Implementazione:

1. Creare utente e gruppo di sistema dedicati, directory e permessi minimi e i due database con migrazioni versionate: events.db (eventi, alert, azioni, meta) e iocs.db.
2. Ingestor per il JSON di ulogd2 con cursore su inode e offset, resistente a rotazione e riavvii, con inserimenti idempotenti grazie al vincolo di unicità sull'hash della riga.
3. Ingestor per le query DNS lette dal journal, con cursore.
4. Ingestor per gli eventi auditd rilevanti, riusando i parser esistenti individuati in M0.
5. Per gli eventi di esecuzione, calcolare lo sha256 dell'eseguibile con cache per percorso, inode e data di modifica.
6. Controllo di integrità all'avvio, job di retention e protezione del disco (soglia di spazio libero e dimensione massima).

Dipendenze: M1.

Test: fixture di righe ulogd2 e di eventi auditd, righe malformate, rotazione del file durante la lettura.

Accettazione: nessun evento perso né duplicato dopo riavvio e rotazione, anche rileggendo gli stessi log; righe malformate registrate e saltate senza bloccare l'ingestor; il database non supera retention e dimensione massima; con il disco quasi pieno lo snapshot passa in stato degradato.

### M3. Sincronizzazione IOC

Obiettivo: tabella locale degli IOC aggiornata e affidabile.

Implementazione:

1. Implementare la sorgente IOC scelta dietro l'interfaccia astratta. Se la sorgente non è ancora decisa, fermarsi e riferire, senza scraping delle pagine web.
2. Interfaccia astratta di sorgente IOC con una implementazione per sorgente.
3. Rispettare i limiti della sorgente con backoff e ripresa dopo errore; chiave o token in un file leggibile solo da root e dall'unità.
4. Normalizzare i valori (indirizzi, domini in minuscolo, hash in minuscolo) e scartare i formati non validi.
5. Aggiornare iocs.db per upsert, rimuovere gli IOC scaduti, usare l'ultimo dataset valido in modalità offline.
6. Timer systemd con intervallo configurabile, in un'unità separata con accesso alla rete.

Dipendenze: decisione sulla sorgente IOC (domanda aperta 1).

Test: sorgente simulata, risposte con errore, limite superato, dati malformati.

Accettazione: dopo un sync la tabella contiene solo IOC validi e non scaduti; un errore di rete non svuota né corrompe la tabella; il numero di richieste resta sotto il limite.

### M4. Matcher e alert

Obiettivo: riscontri positivi trasformati in alert deduplicati.

Implementazione:

1. Match su indirizzo IP di destinazione e sorgente degli eventi di rete.
2. Match su hash sha256 degli eseguibili avviati.
3. Match su dominio con le query DNS registrate, includendo i sottodomini di un dominio IOC.
4. Applicare le regole di gravità. L'allowlist in `/etc/auditd-applet/allowlist.conf` esiste ma è vuota di default: il traffico generato dall'utente durante i pentest viene segnalato come ogni altro.
5. Registrare in `response_actions` le azioni che `response.conf` proporrebbe, senza eseguirle.
6. Generare lo snapshot JSON con conteggi per gravità, ora dell'ultimo sync, stato di salute e ultimi alert, in modo atomico.
7. Comando di test che inserisce un IOC fittizio e verifica l'intera catena.

Dipendenze: M2 e M3.

Test: IOC di prova per ciascun tipo, doppio evento che deve produrre un solo alert con conteggio 2, indirizzo in allowlist, IOC scaduto.

Accettazione: ogni IOC di prova produce l'alert atteso con la gravità giusta; nessun alert per IOC scaduti o in allowlist; lo snapshot non è mai letto a metà.

### M5. Applet

Obiettivo: segnalazione visibile e professionale.

Implementazione:

1. Leggere lo snapshot con monitor di file, senza polling aggressivo.
2. Cambiare icona e mostrare un indicatore in caso di alert, con la gravità più alta.
3. Sezione "Threat intel" nel popup: pallino colorato per gravità, indicatore, tipo, confidenza, numero di fonti, processo o destinazione, ora dell'ultimo avvistamento.
4. Stato di salute: ultimo sync IOC, ingestor attivo, avviso se i dati sono vecchi.
5. Escape di tutto il testo che proviene dai log.

Dipendenze: M4.

Test: snapshot di esempio con ogni gravità, snapshot assente o corrotto, stringhe con markup e caratteri speciali.

Accettazione: un alert di prova compare entro pochi secondi con la gravità corretta; uno snapshot assente o corrotto non manda in errore l'applet; l'applet non richiede privilegi.

### M6. Backup e ripristino

Obiettivo: dati recuperabili dopo una corruzione o un guasto.

Implementazione:

1. Timer systemd giornaliero che crea il backup di events.db con la API di backup di SQLite, lo comprime, lo verifica con `integrity_check` e applica la rotazione (7 giornalieri, 4 settimanali).
2. Scrittura di ogni alert anche in `alerts.jsonl` (solo aggiunta, con rotazione) e nel journal con un tag dedicato.
3. Comandi `auditd-ioc backup verify` e `auditd-ioc restore`, con conferma e rinomina del file corrotto invece della cancellazione.
4. Rilettura dei log dalla data del backup dopo il ripristino.
5. Stato degradato nello snapshot quando un controllo di integrità fallisce o il disco è quasi pieno.

Dipendenze: M2 e M4.

Test: database troncato e con byte alterati di proposito, backup non valido, disco pieno simulato, ripristino seguito dalla rilettura dei log.

Accettazione: da un database corrotto il sistema riparte dall'ultimo backup valido, senza perdere il file originale e senza duplicare eventi; un backup non valido non sostituisce quelli validi; la traccia degli alert resta disponibile in `alerts.jsonl`.

### M7. Hardening, installazione e documentazione

Obiettivo: installabile e rimovibile in modo pulito.

Implementazione:

1. Hardening delle unità systemd (NoNewPrivileges, ProtectSystem, ProtectHome, PrivateTmp, restrizione delle famiglie di socket, accesso alla rete solo per ioc-sync).
2. `install.sh` e `uninstall.sh` idempotenti, con modalità di simulazione.
3. Test automatici e documentazione breve di uso e risoluzione dei problemi.

Dipendenze: M6.

Test: installazione e rimozione ripetute, controllo con `systemd-analyze security`.

Accettazione: dopo l'installazione tutto funziona senza interventi manuali; dopo la rimozione non resta nulla, salvo i dati se richiesto.

## Blocchi tecnici da risolvere prima di iniziare

- Né l'API né il server MCP di ResilientX espongono IOC (verificato). Senza la risposta di ResilientX o un'altra sorgente di liste, M3 non può partire.
- Verificare che il sistema usi NetworkManager, da cui dipende l'approccio al DNS.
- Far analizzare M0 prima di qualsiasi scelta su parser e helper.

## Accettazione finale

| Criterio | Verifica |
| --- | --- |
| Connessioni di rete registrate | Ogni nuova destinazione pubblica compare in SQLite entro pochi secondi, al massimo una volta al minuto |
| Query DNS registrate | Le query del sistema compaiono in SQLite e un dominio IOC di prova produce un alert |
| IOC sincronizzati | Tabella aggiornata, solo valori validi e non scaduti |
| Match corretto | IOC di prova di ogni tipo produce un alert con la gravità prevista |
| Nessuna fuga di dati | Nessuna richiesta esterna contiene dati della macchina |
| Applet senza privilegi | Funziona senza sudoers e legge solo lo snapshot |
| Firewall e DNS invariati | Le regole preesistenti restano identiche, la rimozione è completa |
| Recupero da corruzione | Da un database danneggiato il sistema riparte dall'ultimo backup valido, senza duplicati |
| Risposta attiva predisposta | Catena, ipset e tabella esistono, nessuna azione viene eseguita, `response.conf` è in modo off |

Flusso completo: connessione verso un IOC di prova, evento NFLOG, riga JSON di ulogd2, ingestor, evento in SQLite, matcher, alert, snapshot, icona e riga nel popup dell'applet.

## Perimetro escluso

Applicazione effettiva del blocco di IP e domini (predisposta, descritta nella sezione dedicata), supporto a nftables, ufw e altri firewall oltre a iptables (predisposto con l'interfaccia FirewallBackend), supporto a più macchine, Postgres e Mongo, altre fonti IOC oltre all'interfaccia astratta, match di URL completi, traffico inoltrato (container e VM), conferma o silenziamento degli alert dall'applet, correlazione con i dati CVE, KEV ed EPSS di ResilientX, backup esterno alla macchina.

## Domande aperte

1. Da dove arrivano gli IOC? ResilientX non li espone né via API né via MCP: si attende la risposta alla richiesta inviata a ResilientX e, in alternativa o in parallelo, serve una sorgente con scarico massivo, da scegliere prima di M3.
2. Quali limiti, chiave e condizioni d'uso ha la sorgente scelta?
3. Il sistema usa NetworkManager per rete e DNS? Altrimenti va scelto un altro modo per avere un resolver con log.
4. Le soglie di gravità, il limite di una riga al minuto per destinazione e le retention predefinite (eventi 30 giorni, alert 180 giorni, events.db 2 GB) vanno bene?

## Assunzioni

- Sistema Parrot 7.4 su base Debian 13 con Cinnamon 6.4.10, singola macchina.
- Firewall in uso: solo iptables, backend nft da verificare in M0.
- Python 3 e systemd disponibili, ulogd2, ipset e dnsmasq-base installabili dai repository.
- NetworkManager gestisce rete e DNS, da verificare in M0.
- Il traffico generato dall'utente durante i pentest è atteso: se corrisponde a un IOC viene segnalato come ogni altro, senza esclusioni.
- L'installazione avviene con privilegi di root, l'uso quotidiano senza.
- Il codice dell'applet è in un repository locale a cui Claude Code ha accesso.
