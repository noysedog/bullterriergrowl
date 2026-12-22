"""Ingestor delle query DNS da journald (dnsmasq gestito da NetworkManager).

Approccio: lancia `journalctl --output=json --no-pager -u NetworkManager --cursor-file=<path>` e legge
un record JSON per riga. L'opzione `--cursor-file` fa sì che journalctl stesso salvi il cursore,
quindi al prossimo giro riparte da dove aveva lasciato — nessun bisogno di cursori nostri.

Riga tipica:  "dnsmasq[12345]: query[A] example.com from 127.0.0.1"
              "dnsmasq[12345]: query[AAAA] sub.dom.example from 127.0.0.1"
Si scarta tutto il resto (reply, config, ecc.).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sqlite3
import subprocess
from pathlib import Path

from ..db import meta_get, meta_set, transaction

log = logging.getLogger(__name__)

ERRORS_KEY = "ingest.dns.errors"
DEFAULT_CURSOR = "/var/lib/auditd-applet/journal-dns.cursor"

_QUERY_RE = re.compile(
    r"^dnsmasq(?:-[a-z0-9-]+)?\[\d+\]:\s+query\[(?P<qt>[A-Z0-9]+)\]\s+(?P<dom>\S+)\s+from\s+\S+"
)


def _norm(msg: str, ts_usec: str) -> dict | None:
    m = _QUERY_RE.match(msg)
    if not m:
        return None
    try:
        ts = int(ts_usec) / 1_000_000
    except (TypeError, ValueError):
        return None
    dom = m.group("dom").lower().rstrip(".")
    # scarto nomi "locali" non interessanti
    if not dom or dom in {"localhost"} or dom.endswith(".local") or dom.endswith(".home.arpa"):
        return None
    return {"ts": ts, "source": "dns", "qtype": m.group("qt"), "domain": dom}


def ingest(
    con: sqlite3.Connection,
    *,
    cursor_file: str | os.PathLike = DEFAULT_CURSOR,
    max_lines: int = 50_000,
    journalctl: str = "/usr/bin/journalctl",
) -> dict:
    Path(cursor_file).parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        journalctl, "--output=json", "--no-pager", "--quiet",
        "-u", "NetworkManager",
        f"--cursor-file={cursor_file}",
        "-n", str(max_lines),
    ]
    inserted = dup = err = read = 0
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        log.warning("journalctl non eseguibile o timeout: %s", e)
        return {"read": 0, "inserted": 0, "duplicates": 0, "errors": 1, "fatal": str(e)}
    if proc.returncode not in (0, 1):     # 1 = nessun match
        log.warning("journalctl rc=%s stderr=%s", proc.returncode, proc.stderr.strip()[:200])

    with transaction(con):
        for raw in proc.stdout.splitlines():
            read += 1
            try:
                ev = json.loads(raw)
            except ValueError:
                err += 1
                continue
            msg = ev.get("MESSAGE") or ""
            if not msg:
                continue
            norm = _norm(msg, ev.get("__REALTIME_TIMESTAMP"))
            if norm is None:
                continue
            h = hashlib.sha256(raw.encode()).hexdigest()
            try:
                con.execute(
                    "INSERT INTO events (ts, source, qtype, domain, raw, raw_hash) VALUES (?,?,?,?,?,?)",
                    (norm["ts"], norm["source"], norm["qtype"], norm["domain"], raw, h),
                )
                inserted += 1
            except sqlite3.IntegrityError:
                dup += 1
        if err:
            prev = int(meta_get(con, ERRORS_KEY, "0") or "0")
            meta_set(con, ERRORS_KEY, str(prev + err))
    return {"read": read, "inserted": inserted, "duplicates": dup, "errors": err}
