"""CLI entrypoint dell'ingestor.

Sottocomandi:
  init                    crea/aggiorna gli schemi di events.db e iocs.db
  ingest nflog            consuma /var/log/ulog/audapp.json
  ingest dns              consuma journal NetworkManager (query dnsmasq)
  ingest audit            consuma /var/log/audit/audit.log
  ingest all              esegue tutti e tre in sequenza
  retention               cancella eventi/alert vecchi e applica protezione disco
  check                   PRAGMA quick_check + info di stato
  status                  JSON di stato (conteggi, ultimi cursori, salute)
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from . import db as dbmod
from .retention import enforce_disk_limits, purge_alerts, purge_events

DEFAULT_DATA_DIR = Path(os.environ.get("AUDAPP_DATA", "/var/lib/auditd-applet"))
EVENTS_DB = DEFAULT_DATA_DIR / "events.db"
IOCS_DB = DEFAULT_DATA_DIR / "iocs.db"


def _open_events():
    return dbmod.open_db(EVENTS_DB, "events")


def _open_iocs():
    return dbmod.open_db(IOCS_DB, "iocs")


def cmd_init(_args):
    ec = _open_events(); ic = _open_iocs()
    try:
        print(json.dumps({"events": str(EVENTS_DB), "iocs": str(IOCS_DB),
                          "events_tables": [r[0] for r in ec.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()],
                          "iocs_tables":   [r[0] for r in ic.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]}))
    finally:
        ec.close(); ic.close()


def cmd_ingest(args):
    con = _open_events()
    try:
        out = {}
        if args.source in ("nflog", "all"):
            from .sources import nflog_json
            out["nflog"] = nflog_json.ingest(con, path=args.nflog_path)
        if args.source in ("dns", "all"):
            from .sources import dns_journal
            out["dns"] = dns_journal.ingest(con, cursor_file=args.dns_cursor)
        if args.source in ("audit", "all"):
            from .sources import auditd_tail
            out["audit"] = auditd_tail.ingest(con, path=args.audit_path)
        print(json.dumps(out, default=str))
    finally:
        con.close()


def cmd_retention(args):
    con = _open_events()
    try:
        ev = purge_events(con, keep_days=args.events_days)
        al = purge_alerts(con, keep_days=args.alerts_days)
        disk = enforce_disk_limits(con, EVENTS_DB,
                                   max_db_bytes=args.max_bytes,
                                   min_free_ratio=args.min_free_ratio)
        print(json.dumps({"events_purged": ev, "alerts_purged": al, "disk": disk}))
    finally:
        con.close()


def cmd_check(_args):
    report = {}
    for name, path in (("events", EVENTS_DB), ("iocs", IOCS_DB)):
        if not Path(path).exists():
            report[name] = {"exists": False}
            continue
        con = dbmod.connect(path)
        try:
            report[name] = {
                "exists": True,
                "quick_check": dbmod.quick_check(con),
                "integrity": dbmod.integrity_check(con),
                "size_bytes": Path(path).stat().st_size,
            }
        finally:
            con.close()
    print(json.dumps(report))


def cmd_status(_args):
    con = _open_events()
    try:
        counts = {r["source"]: r["c"] for r in con.execute("SELECT source, COUNT(*) AS c FROM events GROUP BY source")}
        meta = {r["key"]: r["value"] for r in con.execute("SELECT key, value FROM meta")}
        last_ts = con.execute("SELECT MAX(ts) FROM events").fetchone()[0]
        print(json.dumps({"events_per_source": counts, "last_event_ts": last_ts, "meta": meta}))
    finally:
        con.close()


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=os.environ.get("AUDAPP_LOGLEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    p = argparse.ArgumentParser(prog="auditd-ioc")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init").set_defaults(fn=cmd_init)

    i = sub.add_parser("ingest")
    i.add_argument("source", choices=["nflog", "dns", "audit", "all"])
    i.add_argument("--nflog-path", default="/var/log/ulog/audapp.json")
    i.add_argument("--dns-cursor", default="/var/lib/auditd-applet/journal-dns.cursor")
    i.add_argument("--audit-path", default="/var/log/audit/audit.log")
    i.set_defaults(fn=cmd_ingest)

    r = sub.add_parser("retention")
    r.add_argument("--events-days", type=int, default=7)
    r.add_argument("--alerts-days", type=int, default=60)
    r.add_argument("--max-bytes", type=int, default=500 * 1024 * 1024)
    r.add_argument("--min-free-ratio", type=float, default=0.10)
    r.set_defaults(fn=cmd_retention)

    sub.add_parser("check").set_defaults(fn=cmd_check)
    sub.add_parser("status").set_defaults(fn=cmd_status)

    args = p.parse_args(argv)
    return args.fn(args) or 0


if __name__ == "__main__":
    sys.exit(main())
