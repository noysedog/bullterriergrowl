"""Ridondanza alert → syslog (journald) con tag `audapp-alert`.

Timer dedicato: ogni 30 s legge le righe NUOVE di alerts.jsonl (cursor inode+offset in `meta.journal_tail`
dentro events.db) e le inoltra a syslog. In questo modo gli alert sopravvivono a un events.db corrotto:
restano sia in alerts.jsonl (append-only, con rotazione) sia nel journal con tag identificabile.

Esempio di query diagnostica:
    journalctl SYSLOG_IDENTIFIER=audapp-alert -n 20 --no-pager
"""
from __future__ import annotations

import logging
import os
import sqlite3
import syslog
from pathlib import Path

log = logging.getLogger(__name__)

TAG = "audapp-alert"
CURSOR_KEY = "journal_tail.alerts_jsonl"


def _cursor(con: sqlite3.Connection) -> tuple[int, int]:
    row = con.execute("SELECT value FROM meta WHERE key = ?", (CURSOR_KEY,)).fetchone()
    if not row:
        return (0, 0)
    try:
        inode, off = row[0].split(":", 1)
        return (int(inode), int(off))
    except (ValueError, AttributeError):
        return (0, 0)


def _save(con: sqlite3.Connection, inode: int, off: int) -> None:
    con.execute(
        "INSERT INTO meta(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (CURSOR_KEY, f"{inode}:{off}"),
    )


def tail_to_syslog(
    events_db: str | os.PathLike,
    *,
    jsonl: str | os.PathLike = "/var/lib/auditd-applet/alerts.jsonl",
    max_lines: int = 10_000,
) -> dict:
    """Legge le righe nuove di alerts.jsonl e le pubblica su syslog con TAG dedicato."""
    jp = Path(jsonl)
    if not jp.exists():
        return {"forwarded": 0, "reason": "jsonl assente"}
    st = jp.stat()
    con = sqlite3.connect(str(events_db), timeout=10.0, isolation_level=None)
    con.row_factory = sqlite3.Row
    try:
        inode, off = _cursor(con)
        start = off if (inode == st.st_ino and st.st_size >= off) else 0
        forwarded = 0
        syslog.openlog(TAG, syslog.LOG_PID, syslog.LOG_DAEMON)
        try:
            with jp.open("rb") as f:
                f.seek(start)
                for line in f:
                    if not line.endswith(b"\n"):
                        break
                    forwarded += 1
                    if forwarded > max_lines:
                        break
                    # il contenuto è già una stringa JSON single-line → la passiamo tale e quale
                    syslog.syslog(syslog.LOG_INFO, line.decode("utf-8", "replace").rstrip("\n"))
                    start += len(line)
        finally:
            syslog.closelog()
        _save(con, st.st_ino, start)
        return {"forwarded": forwarded, "cursor": f"{st.st_ino}:{start}"}
    finally:
        con.close()
