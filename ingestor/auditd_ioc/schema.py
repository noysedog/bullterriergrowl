"""Schema SQL versionato per events.db e iocs.db.

Ogni migrazione è idempotente (CREATE IF NOT EXISTS) e registrata in `meta`.
Il matcher (M4) userà ATTACH per interrogare i due file insieme.
"""

# ────────── events.db ──────────
# `events`: eventi normalizzati da NFLOG, DNS e auditd.
#   - `source` discrimina fra net, dns, audit.
#   - `raw_hash` è lo SHA-256 della riga grezza originale: vincolo di unicità → idempotenza.
#   - Campi nullable per tutto tranne (ts, source, raw_hash).
# `alerts`: popolati dal matcher (M4). I campi IOC sono COPIATI al momento del match così l'alert resta
#   leggibile anche dopo una ricostruzione di iocs.db.
# `response_actions`: predisposizione per M4+; nella prima versione contiene SOLO stato 'proposed'.
# `meta`: schema_version, cursori di lettura, ultimo sync, stato salute.
EVENTS_MIGRATIONS = [
    # v1 — schema iniziale
    # v2 — colonne target_kind, target_value su alerts (chi è stato colpito dall'IOC)
    """
    CREATE TABLE IF NOT EXISTS meta (
        key   TEXT PRIMARY KEY,
        value TEXT
    );

    CREATE TABLE IF NOT EXISTS events (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        ts         REAL    NOT NULL,                     -- epoch sec con frazione
        source     TEXT    NOT NULL CHECK (source IN ('net','dns','audit')),
        direction  TEXT    CHECK (direction IN ('in','out') OR direction IS NULL),
        protocol   TEXT,                                 -- 'tcp','udp','icmp',...
        src_ip     TEXT,
        dst_ip     TEXT,
        src_port   INTEGER,
        dst_port   INTEGER,
        interface  TEXT,
        prefix     TEXT,                                 -- 'AUDAPP:OUT ' / 'AUDAPP:IN '
        proc       TEXT,                                 -- auditd comm/exe
        exe_path   TEXT,                                 -- auditd exe
        sha256     TEXT,                                 -- hash eseguibile (solo audit exec)
        domain     TEXT,                                 -- normalizzato minuscolo
        qtype      TEXT,                                 -- A/AAAA/HTTPS/...
        raw        TEXT    NOT NULL,                     -- riga originale
        raw_hash   TEXT    NOT NULL UNIQUE               -- SHA-256 della riga raw
    );
    CREATE INDEX IF NOT EXISTS ix_events_ts     ON events(ts);
    CREATE INDEX IF NOT EXISTS ix_events_src    ON events(source, ts);
    CREATE INDEX IF NOT EXISTS ix_events_dstip  ON events(dst_ip)   WHERE dst_ip IS NOT NULL;
    CREATE INDEX IF NOT EXISTS ix_events_srcip  ON events(src_ip)   WHERE src_ip IS NOT NULL;
    CREATE INDEX IF NOT EXISTS ix_events_domain ON events(domain)   WHERE domain IS NOT NULL;
    CREATE INDEX IF NOT EXISTS ix_events_sha256 ON events(sha256)   WHERE sha256 IS NOT NULL;

    CREATE TABLE IF NOT EXISTS alerts (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        ioc_type       TEXT    NOT NULL,                 -- ip|domain|sha256|url
        ioc_value      TEXT    NOT NULL,
        ioc_class      TEXT    NOT NULL,                 -- malicious|anonymizer|suspicious
        ioc_confidence INTEGER NOT NULL,                 -- 0..100
        ioc_sources    INTEGER NOT NULL DEFAULT 1,       -- numero di sorgenti al match
        event_id       INTEGER REFERENCES events(id) ON DELETE SET NULL,
        severity       INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 3), -- 0 bassa, 1 media, 2 alta, 3 critica
        first_seen     REAL    NOT NULL,
        last_seen      REAL    NOT NULL,
        count          INTEGER NOT NULL DEFAULT 1,
        state          TEXT    NOT NULL DEFAULT 'open' CHECK (state IN ('open','ack','closed')),
        dedup_key      TEXT    NOT NULL UNIQUE           -- IOC + destinazione + giorno
    );
    CREATE INDEX IF NOT EXISTS ix_alerts_last_sev ON alerts(last_seen DESC, severity DESC);

    CREATE TABLE IF NOT EXISTS response_actions (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_id   INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
        action     TEXT    NOT NULL CHECK (action IN ('drop_ip','sinkhole_domain')),
        target     TEXT    NOT NULL,
        ttl_sec    INTEGER NOT NULL,
        state      TEXT    NOT NULL DEFAULT 'proposed'
                         CHECK (state IN ('proposed','approved','applied','expired','reverted')),
        reason     TEXT,
        proposed_at REAL   NOT NULL,
        applied_at  REAL
    );
    CREATE INDEX IF NOT EXISTS ix_response_state ON response_actions(state, proposed_at);
    """,
    # v2 — target del match salvato su alerts (per mostrarlo nell'applet senza JOIN)
    """
    ALTER TABLE alerts ADD COLUMN target_kind  TEXT;
    ALTER TABLE alerts ADD COLUMN target_value TEXT;
    """,
]

# ────────── iocs.db ──────────
# `iocs`: indicator record, upsert per (type, value) dal sync (M3).
# `sources_log`: ogni sorgente che ha visto un IOC, per contare le fonti concordanti.
IOCS_MIGRATIONS = [
    """
    CREATE TABLE IF NOT EXISTS meta (
        key   TEXT PRIMARY KEY,
        value TEXT
    );

    CREATE TABLE IF NOT EXISTS iocs (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        type       TEXT    NOT NULL CHECK (type IN ('ip','domain','url','md5','sha1','sha256')),
        value      TEXT    NOT NULL,
        class      TEXT    NOT NULL CHECK (class IN ('malicious','anonymizer','suspicious')),
        confidence INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
        sources    INTEGER NOT NULL DEFAULT 1,
        first_seen REAL,
        last_seen  REAL,
        expires_at REAL,
        synced_at  REAL    NOT NULL,
        malware    TEXT,
        tags       TEXT,                                 -- JSON-encoded list, facoltativo
        UNIQUE(type, value)
    );
    CREATE INDEX IF NOT EXISTS ix_iocs_value   ON iocs(value);
    CREATE INDEX IF NOT EXISTS ix_iocs_expires ON iocs(expires_at);

    CREATE TABLE IF NOT EXISTS sources_log (
        ioc_id   INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
        feed     TEXT    NOT NULL,
        seen_at  REAL    NOT NULL,
        PRIMARY KEY (ioc_id, feed)
    );
    """,
]


def migrations_for(name: str) -> list[str]:
    if name == "events":
        return EVENTS_MIGRATIONS
    if name == "iocs":
        return IOCS_MIGRATIONS
    raise ValueError(f"nome db sconosciuto: {name}")
