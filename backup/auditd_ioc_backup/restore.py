"""Restore guidato da backup: rinomina file corrotto in `.corrupt-<ts>`, estrae backup,
verifica integrity_check, lo mette in posizione, resetta i cursori dell'ingestor.

Dalla spec §Backup e ripristino:
  - Il file danneggiato viene rinominato `*.corrupt-<data>` e MAI cancellato.
  - Dopo il ripristino, i cursori di lettura (meta.cursor.nflog_json, meta.cursor.auditd) tornano a 0
    così gli eventi vengono riletti dai file log (ulogd JSON, audit.log) grazie all'idempotenza (raw_hash UNIQUE).
  - `meta.health` passa a "ok" dopo un restore riuscito.

NON tocchiamo iocs.db: si ricostruisce con un sync di M3.
"""
from __future__ import annotations

import gzip
import logging
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path

from .backup import _integrity_ok, latest_backup  # noqa

log = logging.getLogger(__name__)


def restore(
    target_events_db: str,
    *,
    backup_dir: str = "/var/backups/auditd-applet",
    backup_path: str | None = None,
    reset_cursors: bool = True,
) -> dict:
    """Ripristina events.db dall'ultimo backup valido (o da `backup_path` se dato).

    Non-destructive: il db esistente viene rinominato `.corrupt-<ts>` e MAI cancellato.
    """
    target = Path(target_events_db)
    bk = Path(backup_path) if backup_path else latest_backup(backup_dir)
    if bk is None or not Path(bk).exists():
        return {"restored": False, "reason": "nessun backup disponibile"}

    report: dict = {"backup_used": str(bk), "restored": False}
    with tempfile.TemporaryDirectory(dir=str(target.parent)) as td:
        candidate = Path(td) / "restored.db"
        with gzip.open(str(bk), "rb") as fin, candidate.open("wb") as fout:
            shutil.copyfileobj(fin, fout, 1024 * 1024)

        try:
            problems = _integrity_ok(candidate)
        except sqlite3.DatabaseError as e:
            report["reason"] = f"integrity_check sul backup fallito: file non è un db ({e})"
            return report
        if problems:
            report["reason"] = f"integrity_check sul backup fallito: {problems[:3]}"
            return report
        report["backup_integrity"] = "ok"

        # Opzionale: azzera cursori in modo da far rileggere i log dalla data del backup.
        # NB: sqlite3 può rileggere anche i file wal/shm esistenti del corrupt — li rinominiamo anch'essi.
        if reset_cursors:
            try:
                con = sqlite3.connect(str(candidate))
                con.execute("INSERT INTO meta(key,value) VALUES('cursor.nflog_json','') "
                            "ON CONFLICT(key) DO UPDATE SET value = excluded.value")
                con.execute("INSERT INTO meta(key,value) VALUES('cursor.auditd','') "
                            "ON CONFLICT(key) DO UPDATE SET value = excluded.value")
                con.execute("INSERT INTO meta(key,value) VALUES('health','ok') "
                            "ON CONFLICT(key) DO UPDATE SET value = excluded.value")
                con.execute("INSERT INTO meta(key,value) VALUES('restored_from', ?) "
                            "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (str(bk),))
                con.commit(); con.close()
                report["cursors_reset"] = True
            except Exception as e:
                log.warning("cursors reset fallito: %s", e)
                report["cursors_reset"] = False

        # sposta il vecchio come .corrupt-<ts>
        ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        if target.exists():
            corrupt = target.with_name(f"{target.name}.corrupt-{ts}")
            target.rename(corrupt)
            report["old_renamed_to"] = str(corrupt)
            # anche sidecars WAL/SHM del vecchio db:
            for suf in ("-wal", "-shm"):
                sc = target.with_name(target.name + suf)
                if sc.exists():
                    sc.rename(sc.with_name(sc.name + f".corrupt-{ts}"))

        shutil.move(str(candidate), str(target))
        try:
            target.chmod(0o640)
        except PermissionError:
            pass
        report["restored"] = True
    return report
