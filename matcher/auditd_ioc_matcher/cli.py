"""CLI matcher: run / test-ioc / snapshot-dump."""
from __future__ import annotations

import argparse
import json
import logging
import os
import sqlite3
import sys
import time
from pathlib import Path

from . import matcher, snapshot
from .config import load_allowlist, load_response_policy

DATA_DIR = Path(os.environ.get("AUDAPP_DATA", "/var/lib/auditd-applet"))
# Snapshot in /run (tmpfs, world-readable): l'applet gira come utente normale e deve leggerlo.
# I db restano in /var/lib (0640 audapp:audapp) — dati sensibili non vanno in /run.
RUN_DIR = Path(os.environ.get("AUDAPP_RUN", "/run/auditd-applet"))
EVENTS_DB = DATA_DIR / "events.db"
IOCS_DB = DATA_DIR / "iocs.db"
SNAPSHOT = RUN_DIR / "snapshot.json"
JSONL = DATA_DIR / "alerts.jsonl"


def _open(path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(path), timeout=10.0, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout = 5000")
    return con


def cmd_run(args):
    con = _open(Path(args.events_db))
    try:
        rep = matcher.run_match(
            con, str(args.iocs_db),
            allowlist=load_allowlist(args.allowlist),
            response=load_response_policy(args.response),
            jsonl_path=Path(args.jsonl) if args.jsonl else None,
        )
        # rigenera snapshot sempre, anche se 0 nuovi match: conteggi e health cambiano col tempo
        ioc = _open(Path(args.iocs_db))
        try:
            snap = snapshot.build(con, ioc)
            snapshot.write_atomic(snap, Path(args.snapshot))
            rep["snapshot"] = str(args.snapshot)
            rep["snapshot_counts"] = snap["counts"]
            rep["snapshot_new_urgent"] = snap["new_urgent"]
        finally:
            ioc.close()
        print(json.dumps(rep, default=str))
    finally:
        con.close()


def cmd_test_ioc(args):
    """Inietta un IOC di prova in iocs.db + inserisce un evento di prova in events.db, poi lancia match."""
    now = time.time()
    value = args.value
    typ = args.type
    con_e = _open(Path(args.events_db))
    con_i = _open(Path(args.iocs_db))
    try:
        matcher.inject_test_ioc(con_i, value, typ)
        # evento sintetico coerente col tipo
        import hashlib as _h
        raw = f"TEST {now} {typ} {value}"
        rhash = _h.sha256(raw.encode()).hexdigest()
        if typ == "ip":
            con_e.execute(
                "INSERT INTO events (ts, source, direction, dst_ip, raw, raw_hash) "
                "VALUES (?, 'net', 'out', ?, ?, ?)",
                (now, value, raw, rhash))
        elif typ == "domain":
            con_e.execute(
                "INSERT INTO events (ts, source, qtype, domain, raw, raw_hash) "
                "VALUES (?, 'dns', 'A', ?, ?, ?)", (now, value, raw, rhash))
        elif typ == "sha256":
            con_e.execute(
                "INSERT INTO events (ts, source, sha256, raw, raw_hash) "
                "VALUES (?, 'audit', ?, ?, ?)", (now, value, raw, rhash))
        else:
            raise SystemExit(f"tipo non supportato: {typ}")
        rep = matcher.run_match(
            con_e, str(args.iocs_db),
            allowlist=load_allowlist(args.allowlist),
            response=load_response_policy(args.response),
            jsonl_path=Path(args.jsonl) if args.jsonl else None,
        )
        ioc = _open(Path(args.iocs_db))
        try:
            snap = snapshot.build(con_e, ioc)
            snapshot.write_atomic(snap, Path(args.snapshot))
            rep["snapshot_counts"] = snap["counts"]
        finally:
            ioc.close()
        print(json.dumps({"injected": {"type": typ, "value": value}, "match_report": rep}, default=str))
    finally:
        con_e.close(); con_i.close()


def cmd_snapshot(args):
    """Rigenera lo snapshot senza matchare (utile per debug)."""
    e = _open(Path(args.events_db)); i = _open(Path(args.iocs_db))
    try:
        snap = snapshot.build(e, i)
        snapshot.write_atomic(snap, Path(args.snapshot))
        print(json.dumps(snap, default=str))
    finally:
        e.close(); i.close()


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=os.environ.get("AUDAPP_LOGLEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    p = argparse.ArgumentParser(prog="auditd-ioc-matcher")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, fn in (("run", cmd_run), ("snapshot", cmd_snapshot)):
        sp = sub.add_parser(name)
        _add_paths(sp)
        sp.set_defaults(fn=fn)
    t = sub.add_parser("test-ioc", help="inietta IOC+evento di prova e lancia match")
    _add_paths(t)
    t.add_argument("--type", choices=["ip", "domain", "sha256"], default="ip")
    t.add_argument("--value", required=True)
    t.set_defaults(fn=cmd_test_ioc)
    args = p.parse_args(argv)
    return args.fn(args) or 0


def _add_paths(sp):
    sp.add_argument("--events-db", default=str(EVENTS_DB))
    sp.add_argument("--iocs-db", default=str(IOCS_DB))
    sp.add_argument("--snapshot", default=str(SNAPSHOT))
    sp.add_argument("--jsonl", default=str(JSONL))
    sp.add_argument("--allowlist", default="/etc/auditd-applet/allowlist.conf")
    sp.add_argument("--response", default="/etc/auditd-applet/response.conf")


if __name__ == "__main__":
    sys.exit(main())
