"""Ingestor del file JSON di ulogd2 (una riga per pacchetto) scritto dalle regole M1.

Riusa `cursors.read_new_lines`: resistenza a rotazione e riavvii.
Idempotenza: `events.raw_hash = SHA-256(riga)` con UNIQUE constraint; i duplicati vengono ignorati.
Righe malformate: incrementano contatore `ingest.nflog.errors` nel meta, non interrompono.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
from pathlib import Path

from .. import cursors
from ..db import meta_get, meta_set, transaction

log = logging.getLogger(__name__)

CURSOR_KEY = "cursor.nflog_json"
ERRORS_KEY = "ingest.nflog.errors"
DEFAULT_PATH = "/var/log/ulog/audapp.json"

# mappa protocollo IP → nome
_PROTO = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}


def _direction(prefix: str) -> str | None:
    if "OUT" in prefix:
        return "out"
    if "IN" in prefix:
        return "in"
    return None


def _norm(rec: dict) -> dict | None:
    """Normalizza una riga JSON di ulogd2 nel formato della tabella events. None se da scartare."""
    prefix = rec.get("oob.prefix") or rec.get("oob_prefix") or ""
    if "AUDAPP:" not in prefix:
        return None                                       # riga di un altro stack ulogd, non nostra
    # timestamp: ulogd mette `timestamp` ISO oppure `oob.time.sec`+`oob.time.usec`
    ts = rec.get("timestamp")
    if ts:
        # forma ISO 2026-12-20T15:30:00(.123456); conversione best-effort
        import datetime as _dt
        try:
            ts_f = _dt.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
        except ValueError:
            ts_f = float(rec.get("oob.time.sec") or 0)
    else:
        ts_f = float(rec.get("oob.time.sec") or 0) + float(rec.get("oob.time.usec") or 0) / 1e6

    proto_num = rec.get("ip.protocol") or rec.get("orig.ip.protocol")
    try:
        proto = _PROTO.get(int(proto_num)) if proto_num is not None else None
    except (TypeError, ValueError):
        proto = None

    return {
        "ts": ts_f,
        "source": "net",
        "direction": _direction(prefix),
        "protocol": proto,
        "src_ip": rec.get("src_ip") or rec.get("orig.ip.saddr.str"),
        "dst_ip": rec.get("dest_ip") or rec.get("orig.ip.daddr.str"),
        "src_port": rec.get("src_port") or rec.get("orig.l4.sport") or rec.get("l4.sport"),
        "dst_port": rec.get("dest_port") or rec.get("orig.l4.dport") or rec.get("l4.dport"),
        "interface": rec.get("oob.in") or rec.get("oob.out"),
        "prefix": prefix.strip(),
    }


def ingest(con: sqlite3.Connection, *, path: str | os.PathLike = DEFAULT_PATH, max_lines: int = 50_000) -> dict:
    """Legge le righe nuove, inserisce in `events`. Ritorna statistiche del batch."""
    it, start_cur = cursors.read_new_lines(path, cursors.load(con, CURSOR_KEY))
    inserted = dup = err = read = 0
    cur_pos = start_cur
    with transaction(con):
        for raw in it:
            read += 1
            if read > max_lines:
                break
            cur_pos = cursors.advance(cur_pos, raw)
            try:
                rec = json.loads(raw.decode("utf-8", "replace"))
                norm = _norm(rec)
                if norm is None:
                    continue
                h = hashlib.sha256(raw).hexdigest()
                try:
                    con.execute(
                        """INSERT INTO events
                           (ts, source, direction, protocol, src_ip, dst_ip, src_port, dst_port,
                            interface, prefix, raw, raw_hash)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (
                            norm["ts"], norm["source"], norm["direction"], norm["protocol"],
                            norm["src_ip"], norm["dst_ip"], norm["src_port"], norm["dst_port"],
                            norm["interface"], norm["prefix"], raw.decode("utf-8", "replace"), h,
                        ),
                    )
                    inserted += 1
                except sqlite3.IntegrityError:
                    dup += 1
            except (ValueError, UnicodeDecodeError) as e:
                err += 1
                log.warning("riga NFLOG malformata saltata: %s", e)
        cursors.save(con, CURSOR_KEY, cur_pos)
        if err:
            prev = int(meta_get(con, ERRORS_KEY, "0") or "0")
            meta_set(con, ERRORS_KEY, str(prev + err))
    return {"read": read, "inserted": inserted, "duplicates": dup, "errors": err,
            "cursor": {"inode": cur_pos.inode, "offset": cur_pos.offset}}
