"""Backup di events.db con sqlite3.Connection.backup() + gzip + integrity_check.

Policy rotazione: 7 copie giornaliere + 4 copie settimanali. Un backup non valido NON sostituisce
quelli validi: viene scartato e rinominato `.rejected-<ts>` prima di essere eliminato.
"""
from __future__ import annotations

import gzip
import logging
import os
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path

log = logging.getLogger(__name__)

DEFAULT_DIR = Path("/var/backups/auditd-applet")
DAILY_PREFIX = "events.db.daily."
WEEKLY_PREFIX = "events.db.weekly."
KEEP_DAILY = 7
KEEP_WEEKLY = 4


def _ts(fmt: str = "%Y%m%d-%H%M") -> str:
    return time.strftime(fmt, time.gmtime())


def _integrity_ok(path: Path) -> list[str]:
    """Apre un db e lancia PRAGMA integrity_check. Lista vuota = ok. Lista non vuota = problemi."""
    con = sqlite3.connect(str(path), timeout=10.0)
    try:
        rows = con.execute("PRAGMA integrity_check").fetchall()
        msgs = [r[0] for r in rows]
        return [] if msgs == ["ok"] else msgs
    finally:
        con.close()


def _backup_sqlite(src: Path, dst: Path) -> None:
    """Copia coerente a db in uso usando la Backup API."""
    src_con = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=10.0)
    dst_con = sqlite3.connect(str(dst), timeout=10.0)
    try:
        src_con.backup(dst_con)
    finally:
        src_con.close()
        dst_con.close()


def _gzip_file(src: Path, dst_gz: Path) -> None:
    with src.open("rb") as fin, gzip.open(str(dst_gz), "wb", compresslevel=6) as fout:
        shutil.copyfileobj(fin, fout, 1024 * 1024)


def _list_backups(dir_: Path, prefix: str) -> list[Path]:
    if not dir_.exists():
        return []
    return sorted(dir_.glob(prefix + "*.db.gz"))


def _is_weekly_slot() -> bool:
    """Un backup diventa anche weekly il lunedì (0 = lun)."""
    return time.gmtime().tm_wday == 0


def _rotate(dir_: Path, prefix: str, keep: int) -> int:
    files = _list_backups(dir_, prefix)
    removed = 0
    while len(files) > keep:
        oldest = files.pop(0)
        oldest.unlink(missing_ok=True)
        removed += 1
    return removed


def run_backup(events_db: str | os.PathLike, out_dir: str | os.PathLike = DEFAULT_DIR) -> dict:
    """Esegue un backup giornaliero (+ weekly se lunedì).

    Passi: Backup API → integrity_check sulla copia → gzip → rotazione.
    Un backup non valido viene rinominato `.rejected-<ts>` e cancellato dopo.
    """
    src = Path(events_db)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    report: dict = {"created": [], "rejected": None, "rotated_daily": 0, "rotated_weekly": 0}

    if not src.exists():
        raise FileNotFoundError(f"sorgente assente: {src}")

    with tempfile.TemporaryDirectory(dir=str(out)) as td:
        tmp = Path(td) / "copy.db"
        _backup_sqlite(src, tmp)
        problems = _integrity_ok(tmp)
        if problems:
            rejected = out / f"{DAILY_PREFIX}{_ts()}.db.gz.rejected-{int(time.time())}"
            _gzip_file(tmp, rejected)
            report["rejected"] = {"path": str(rejected), "problems": problems[:3]}
            log.error("backup rifiutato per integrity_check: %s", problems[:3])
            # cancella il rifiuto dopo averlo nominato: il nome è il log
            rejected.unlink(missing_ok=True)
            return report

        daily_path = out / f"{DAILY_PREFIX}{_ts()}.db.gz"
        _gzip_file(tmp, daily_path)
        os.chmod(daily_path, 0o600)
        report["created"].append(str(daily_path))

        if _is_weekly_slot():
            weekly_path = out / f"{WEEKLY_PREFIX}{_ts()}.db.gz"
            shutil.copy2(daily_path, weekly_path)
            os.chmod(weekly_path, 0o600)
            report["created"].append(str(weekly_path))

    report["rotated_daily"] = _rotate(out, DAILY_PREFIX, KEEP_DAILY)
    report["rotated_weekly"] = _rotate(out, WEEKLY_PREFIX, KEEP_WEEKLY)
    return report


def latest_backup(dir_: str | os.PathLike = DEFAULT_DIR) -> Path | None:
    out = Path(dir_)
    daily = _list_backups(out, DAILY_PREFIX)
    weekly = _list_backups(out, WEEKLY_PREFIX)
    all_ = sorted(daily + weekly, key=lambda p: p.stat().st_mtime)
    return all_[-1] if all_ else None


def verify_latest(dir_: str | os.PathLike = DEFAULT_DIR) -> dict:
    """Scompatta l'ultimo backup in un tmp e lancia integrity_check."""
    bk = latest_backup(dir_)
    if bk is None:
        return {"backup": None, "ok": False, "reason": "nessun backup presente"}
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / "restored.db"
        with gzip.open(str(bk), "rb") as fin, tmp.open("wb") as fout:
            shutil.copyfileobj(fin, fout, 1024 * 1024)
        problems = _integrity_ok(tmp)
        return {"backup": str(bk), "ok": not problems, "problems": problems[:3]}
