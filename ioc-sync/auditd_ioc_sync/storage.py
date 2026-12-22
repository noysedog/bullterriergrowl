"""Upsert IOC in iocs.db + registrazione sorgente in sources_log + scadenze.

Dipende dallo schema M2 (`ingestor/auditd_ioc/schema.py`). Qui apriamo la connessione
senza importare quel package: `db.py` del sync è intenzionalmente minimale per NON dipendere
dal package `auditd_ioc`. In produzione i due package sono installati in /usr/local/share/.
"""
from __future__ import annotations

import json
import logging
import sqlite3
import time
from contextlib import contextmanager
from typing import Iterable, Iterator

from .base import IOC

log = logging.getLogger(__name__)


def connect(path: str) -> sqlite3.Connection:
    con = sqlite3.connect(path, timeout=10.0, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode = WAL")
    con.execute("PRAGMA synchronous = NORMAL")
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 5000")
    return con


def open_db(path: str) -> sqlite3.Connection:
    """Apre iocs.db e applica le migrations se mancano (robusto all'ordine di install M2/M3).

    Importa `auditd_ioc.schema.IOCS_MIGRATIONS` se disponibile (installato da M2 nello stesso
    `/usr/local/share/auditd-applet/`); altrimenti usa una copia locale minimale.
    """
    from pathlib import Path
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    con = connect(path)
    try:
        from auditd_ioc.schema import IOCS_MIGRATIONS as _IM          # noqa: WPS433
    except Exception:
        _IM = _FALLBACK_IOCS_MIGRATIONS
    # applica solo migrations non ancora registrate in meta.schema_version
    try:
        row = con.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
        cur_v = int(row["value"]) if row else 0
    except sqlite3.OperationalError:
        cur_v = 0
    for i, sql in enumerate(_IM, start=1):
        if i <= cur_v:
            continue
        con.executescript(sql)
        con.execute("INSERT INTO meta(key, value) VALUES('schema_version', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (str(i),))
    return con


# Fallback usato solo se il package auditd_ioc di M2 non è importabile.
# Mantieni allineato con ingestor/auditd_ioc/schema.py:IOCS_MIGRATIONS.
_FALLBACK_IOCS_MIGRATIONS = [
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
        tags       TEXT,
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


@contextmanager
def transaction(con: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    con.execute("BEGIN IMMEDIATE")
    try:
        yield con
    except Exception:
        if con.in_transaction:
            con.execute("ROLLBACK")
        raise
    else:
        if con.in_transaction:
            con.execute("COMMIT")


def meta_get(con: sqlite3.Connection, key: str, default: str | None = None) -> str | None:
    row = con.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def meta_set(con: sqlite3.Connection, key: str, value: str) -> None:
    con.execute(
        "INSERT INTO meta(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )


def upsert_batch(con: sqlite3.Connection, feed: str, iocs: Iterable[IOC]) -> dict:
    """Upsert una lista di IOC provenienti da un feed.

    Regole:
    - `confidence` finale = max(esistente, nuovo).
    - `last_seen` finale = max(esistente, nuovo).
    - `first_seen` finale = min(esistente, nuovo) (solo se entrambi noti).
    - `expires_at` finale = max(esistente, nuovo).
    - `sources` ricalcolato come count distinct dei feed in `sources_log`.
    """
    now = time.time()
    ins = upd = skipped = 0
    with transaction(con):
        for ioc in iocs:
            if not ioc.value:
                skipped += 1
                continue
            row = con.execute("SELECT id, confidence, first_seen, last_seen, expires_at "
                              "FROM iocs WHERE type = ? AND value = ?",
                              (ioc.type, ioc.value)).fetchone()
            tags_json = json.dumps(list(ioc.tags)) if ioc.tags else None
            if row is None:
                cur = con.execute(
                    """INSERT INTO iocs
                       (type, value, class, confidence, sources, first_seen, last_seen,
                        expires_at, synced_at, malware, tags)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                    (ioc.type, ioc.value, ioc.cls, ioc.confidence, 1,
                     ioc.first_seen, ioc.last_seen, ioc.expires_at, now,
                     ioc.malware, tags_json),
                )
                ioc_id = cur.lastrowid
                ins += 1
            else:
                new_conf = max(row["confidence"], ioc.confidence)
                new_first = row["first_seen"] if row["first_seen"] is not None and \
                    (ioc.first_seen is None or row["first_seen"] <= ioc.first_seen) else ioc.first_seen
                new_last = max(row["last_seen"] or 0, ioc.last_seen or 0) or None
                new_exp = max(row["expires_at"] or 0, ioc.expires_at or 0) or None
                con.execute(
                    """UPDATE iocs SET confidence = ?, first_seen = ?, last_seen = ?,
                       expires_at = ?, synced_at = ?,
                       malware = COALESCE(?, malware),
                       tags = COALESCE(?, tags)
                       WHERE id = ?""",
                    (new_conf, new_first, new_last, new_exp, now,
                     ioc.malware, tags_json, row["id"]),
                )
                ioc_id = row["id"]
                upd += 1
            # feed/seen_at nella sources_log
            con.execute(
                """INSERT INTO sources_log (ioc_id, feed, seen_at)
                   VALUES (?,?,?)
                   ON CONFLICT(ioc_id, feed) DO UPDATE SET seen_at = excluded.seen_at""",
                (ioc_id, feed, now),
            )
            # ricalcola sources = COUNT(DISTINCT feed)
            con.execute(
                "UPDATE iocs SET sources = "
                "  (SELECT COUNT(*) FROM sources_log WHERE ioc_id = ?) "
                "WHERE id = ?", (ioc_id, ioc_id),
            )
    return {"inserted": ins, "updated": upd, "skipped": skipped}


def expire_old(con: sqlite3.Connection, *, now: float | None = None) -> int:
    now = now or time.time()
    with transaction(con):
        cur = con.execute("DELETE FROM iocs WHERE expires_at IS NOT NULL AND expires_at < ?", (now,))
        return cur.rowcount
