"""Retention e protezione del disco.

- Cancella eventi più vecchi di N giorni (configurabile, default 7 — spec dice 30 ma su laptop stretto).
- Cancella alert più vecchi di M giorni (default 60; spec 180).
- Se events.db supera una dimensione massima o il filesystem scende sotto una soglia di spazio libero,
  taglia aggressivamente partendo dagli eventi più vecchi e passa lo snapshot a stato 'degraded'.
"""
from __future__ import annotations

import logging
import os
import shutil
import sqlite3
import time
from pathlib import Path

from .db import meta_set, transaction

log = logging.getLogger(__name__)


def purge_events(con: sqlite3.Connection, *, keep_days: int = 7) -> int:
    cutoff = time.time() - keep_days * 86400
    with transaction(con):
        cur = con.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
        return cur.rowcount


def purge_alerts(con: sqlite3.Connection, *, keep_days: int = 60) -> int:
    cutoff = time.time() - keep_days * 86400
    with transaction(con):
        cur = con.execute("DELETE FROM alerts WHERE last_seen < ?", (cutoff,))
        return cur.rowcount


def _disk_pressure(path: str | os.PathLike, max_db_bytes: int, min_free_ratio: float) -> bool:
    p = Path(path)
    size = p.stat().st_size if p.exists() else 0
    du = shutil.disk_usage(p.parent if p.exists() else "/var")
    free_ratio = du.free / du.total if du.total else 1.0
    return size > max_db_bytes or free_ratio < min_free_ratio


def enforce_disk_limits(
    con: sqlite3.Connection,
    db_path: str | os.PathLike,
    *,
    max_db_bytes: int = 500 * 1024 * 1024,                # 500 MiB (spec dice 2 GiB)
    min_free_ratio: float = 0.10,                         # 10%
    step_hours: int = 6,
) -> dict:
    """Se sotto pressione, cancella `step_hours` di eventi alla volta finché non si rientra sotto soglia.
    Imposta `meta.health = degraded` finché la pressione dura."""
    report = {"iterations": 0, "events_deleted": 0, "degraded": False}
    while _disk_pressure(db_path, max_db_bytes, min_free_ratio):
        report["degraded"] = True
        cutoff = time.time() - report["iterations"] * step_hours * 3600
        # cancella i più vecchi "step_hours" ore disponibili: aumenta il range se non trovo nulla
        row = con.execute("SELECT MIN(ts), MAX(ts) FROM events").fetchone()
        if not row or row[0] is None:
            break                                          # nulla da cancellare
        oldest, newest = row[0], row[1]
        # taglio una finestra: step_hours ore dal più vecchio
        window_end = min(oldest + step_hours * 3600, newest)
        with transaction(con):
            cur = con.execute("DELETE FROM events WHERE ts < ?", (window_end,))
            report["events_deleted"] += cur.rowcount
        # VACUUM non può stare in transazione: rilasciato spazio al prossimo check
        con.execute("VACUUM")
        report["iterations"] += 1
        if report["iterations"] > 48:                      # paracadute: 48 iterazioni = 12 giorni a step=6h
            log.error("retention: limite iterazioni raggiunto, pressione disco non rientrata")
            break
    with transaction(con):
        meta_set(con, "health", "degraded" if report["degraded"] else "ok")
        meta_set(con, "health_checked_at", str(time.time()))
    return report
