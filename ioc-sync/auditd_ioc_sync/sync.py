"""Orchestrator del sync IOC.

Esegue ciascuna sorgente in try/except: se una fallisce, le altre proseguono e i dati esistenti
restano al loro posto (requisito spec: "un errore di rete non svuota né corrompe la tabella").

Solo se TUTTE le sorgenti falliscono, si marca meta.sync_error e non si tocca iocs.db.
"""
from __future__ import annotations

import logging
import sqlite3
import time
from typing import Sequence

from . import storage
from .base import IOCSource

log = logging.getLogger(__name__)


def run(con: sqlite3.Connection, sources: Sequence[IOCSource]) -> dict:
    report: dict = {"started_at": time.time(), "feeds": {}, "expired": 0, "all_failed": False}
    successes = 0
    for src in sources:
        try:
            iocs = list(src.fetch())                      # materializza per non tenere aperta la connessione HTTP in transazione
        except Exception as e:
            log.error("sync feed=%s FALLITO: %s", src.name, e)
            report["feeds"][src.name] = {"error": str(e)}
            storage.meta_set(con, f"sync.last_error.{src.name}",
                             f"{int(time.time())}:{str(e)[:200]}")
            continue
        try:
            stats = storage.upsert_batch(con, src.name, iocs)
            stats["fetched"] = len(iocs)
            report["feeds"][src.name] = stats
            storage.meta_set(con, f"sync.last_success.{src.name}", str(int(time.time())))
            successes += 1
        except Exception as e:
            log.error("upsert feed=%s FALLITO: %s", src.name, e)
            report["feeds"][src.name] = {"error_upsert": str(e), "fetched": len(iocs)}

    if successes:
        report["expired"] = storage.expire_old(con)
        storage.meta_set(con, "sync.last_success", str(int(time.time())))
    else:
        report["all_failed"] = True
        log.warning("sync: TUTTE le sorgenti sono fallite, dataset invariato")
        storage.meta_set(con, "sync.last_error", str(int(time.time())))

    report["ended_at"] = time.time()
    return report
