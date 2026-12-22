"""Ingestor del log auditd: tail di /var/log/audit/audit.log con cursore inode+offset.

Riusa `auditlib.parse` + `auditlib.classify` dall'applet originale per riconoscere gli eventi rilevanti.
Scarta i record non classificati (rumore). Calcola SHA-256 degli eseguibili con cache.

Permessi: audit.log è `root:root 0600` di default. Opzioni:
  1. aggiungere l'utente del servizio al gruppo che possiede audit.log (richiede chgrp lato installer),
  2. o eseguire l'ingestor auditd come root in un'unità separata.
L'installer M2 adotta l'opzione 2 solo per questa sorgente, con hardening systemd massimo.
"""
from __future__ import annotations

import hashlib
import logging
import os
import sqlite3
import sys
from pathlib import Path

from .. import cursors
from ..db import meta_get, meta_set, transaction
from ..exec_hash import sha256_of

log = logging.getLogger(__name__)

CURSOR_KEY = "cursor.auditd"
ERRORS_KEY = "ingest.audit.errors"
DEFAULT_PATH = "/var/log/audit/audit.log"

# importa auditlib dall'applet esistente: il package non lo contiene, lo risolviamo via sys.path runtime.
def _load_auditlib():
    # path tipico post-install dell'applet di M0: ~/.local/share/audit-monitor
    for p in (
        Path(os.environ.get("AUDITLIB_DIR", "")),
        Path.home() / ".local/share/audit-monitor",
        Path("/usr/local/share/auditd-applet"),
        Path(__file__).resolve().parents[3] / "ingestor",   # dev checkout
        Path(__file__).resolve().parents[3],                # dev checkout root (contiene auditlib.py)
    ):
        if p and (p / "auditlib.py").exists():
            if str(p) not in sys.path:
                sys.path.insert(0, str(p))
            import importlib
            return importlib.import_module("auditlib")
    raise RuntimeError("auditlib.py non trovato: imposta AUDITLIB_DIR")


def ingest(con: sqlite3.Connection, *, path: str | os.PathLike = DEFAULT_PATH, max_lines: int = 200_000) -> dict:
    A = _load_auditlib()
    it, start_cur = cursors.read_new_lines(path, cursors.load(con, CURSOR_KEY))
    read = inserted = dup = err = 0
    cur_pos = start_cur
    buffer: list[str] = []                                  # righe dello stesso evento aggregato da auditlib.parse

    def flush() -> int:
        """Processa il buffer corrente, ritorna # eventi inseriti."""
        nonlocal inserted, dup, err
        if not buffer:
            return 0
        n = 0
        try:
            events = A.parse(buffer)
        except Exception as e:                              # parser fragile su righe corrotte: contare e saltare
            err += 1
            log.warning("auditlib.parse ha sollevato %s", e)
            return 0
        for e in events:
            cls = A.classify(e)
            if not cls:
                continue
            raw_block = "\n".join(e["raw"])
            h = hashlib.sha256(raw_block.encode()).hexdigest()
            exe = (cls.get("detail") or "").split()[0] if cls.get("detail", "").startswith("/") else None
            sha = sha256_of(exe) if exe and Path(exe).is_file() else None
            try:
                con.execute(
                    """INSERT INTO events (ts, source, proc, exe_path, sha256, raw, raw_hash)
                       VALUES (?,?,?,?,?,?,?)""",
                    (e["ts"], "audit", cls.get("proc"), exe, sha, raw_block, h),
                )
                n += 1
            except sqlite3.IntegrityError:
                dup += 1
        return n

    with transaction(con):
        prev_ts_tuple: tuple[str, str, str] | None = None
        for raw in it:
            read += 1
            if read > max_lines:
                break
            cur_pos = cursors.advance(cur_pos, raw)
            line = raw.decode("utf-8", "replace").rstrip("\n")
            # riga nuova = nuovo evento se cambia (sec, ms, serial) nell'header
            m = A.HDR.match(line)
            if m:
                _, sec, ms, ser, _ = m.groups()
                this = (sec, ms, ser)
                if prev_ts_tuple is not None and this != prev_ts_tuple:
                    inserted += flush()
                    buffer.clear()
                prev_ts_tuple = this
            buffer.append(line)
        inserted += flush()
        cursors.save(con, CURSOR_KEY, cur_pos)
        if err:
            prevn = int(meta_get(con, ERRORS_KEY, "0") or "0")
            meta_set(con, ERRORS_KEY, str(prevn + err))
    return {"read": read, "inserted": inserted, "duplicates": dup, "errors": err,
            "cursor": {"inode": cur_pos.inode, "offset": cur_pos.offset}}
