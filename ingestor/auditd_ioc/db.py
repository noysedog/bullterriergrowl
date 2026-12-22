"""Gestione connessioni SQLite: WAL, PRAGMA, migrazioni, backup, integrity check."""
from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from . import schema

_SCHEMA_KEY = "schema_version"


def connect(path: str | os.PathLike, *, timeout: float = 10.0) -> sqlite3.Connection:
    """Apre la connessione con pragma adatti a ingestor concorrente singolo + letture dall'applet."""
    con = sqlite3.connect(str(path), timeout=timeout, isolation_level=None)  # autocommit; usiamo BEGIN/COMMIT a mano
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode = WAL")
    con.execute("PRAGMA synchronous = NORMAL")          # fsync al commit, non ad ogni write
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 5000")
    return con


def _applied_version(con: sqlite3.Connection) -> int:
    try:
        row = con.execute("SELECT value FROM meta WHERE key = ?", (_SCHEMA_KEY,)).fetchone()
        return int(row["value"]) if row else 0
    except sqlite3.OperationalError:
        return 0  # tabella meta non esiste ancora


def migrate(con: sqlite3.Connection, name: str) -> int:
    """Applica tutte le migrazioni mancanti per il db dato. Ritorna la nuova versione."""
    migs = schema.migrations_for(name)
    cur_v = _applied_version(con)
    with transaction(con):
        for i, sql in enumerate(migs, start=1):
            if i <= cur_v:
                continue
            con.executescript(sql)
            con.execute(
                "INSERT INTO meta(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (_SCHEMA_KEY, str(i)),
            )
    return len(migs)


def open_db(path: str | os.PathLike, name: str) -> sqlite3.Connection:
    """Apre e porta il db a schema aggiornato. Il chiamante è responsabile di chiuderlo."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    con = connect(path)
    migrate(con, name)
    return con


@contextmanager
def transaction(con: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Transazione IMMEDIATE: si blocca il db subito, evita deadlock a due scritture concorrenti.

    `executescript()` committa implicitamente: se accade dentro il with, in uscita la
    transazione è già chiusa e un COMMIT secco fallirebbe. Qui controlliamo `in_transaction`
    prima di COMMIT/ROLLBACK per essere robusti a quel caso.
    """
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


def quick_check(con: sqlite3.Connection) -> bool:
    row = con.execute("PRAGMA quick_check").fetchone()
    return (row[0] if row else "") == "ok"


def integrity_check(con: sqlite3.Connection) -> list[str]:
    """Ritorna la lista di problemi; vuota se tutto ok."""
    rows = con.execute("PRAGMA integrity_check").fetchall()
    msgs = [r[0] for r in rows]
    return [] if msgs == ["ok"] else msgs


# ────────── meta key-value (cursori, ultimo sync, ecc.) ──────────
def meta_get(con: sqlite3.Connection, key: str, default: str | None = None) -> str | None:
    row = con.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def meta_set(con: sqlite3.Connection, key: str, value: str) -> None:
    con.execute(
        "INSERT INTO meta(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )
