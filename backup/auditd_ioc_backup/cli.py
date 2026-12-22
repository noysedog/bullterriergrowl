"""CLI M6: auditd-ioc-backup {run|verify|restore|rotate-jsonl|journal-tail}"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from . import backup as bk
from . import journal_tail, jsonl_rotate, restore as rst

DATA_DIR = Path(os.environ.get("AUDAPP_DATA", "/var/lib/auditd-applet"))
BACKUP_DIR = Path(os.environ.get("AUDAPP_BACKUP_DIR", "/var/backups/auditd-applet"))
EVENTS_DB = DATA_DIR / "events.db"
ALERTS_JSONL = DATA_DIR / "alerts.jsonl"


def cmd_run(args):
    print(json.dumps(bk.run_backup(args.events_db, args.backup_dir)))


def cmd_verify(args):
    print(json.dumps(bk.verify_latest(args.backup_dir)))


def cmd_restore(args):
    if not args.yes:
        print(f"ATTENZIONE: questo sostituisce {args.events_db} con l'ultimo backup valido.")
        print("Il file esistente viene preservato come *.corrupt-<ts>. Riconferma con --yes.")
        return 2
    print(json.dumps(rst.restore(args.events_db, backup_dir=args.backup_dir,
                                 backup_path=args.backup_path,
                                 reset_cursors=not args.no_reset_cursors)))


def cmd_rotate_jsonl(args):
    print(json.dumps(jsonl_rotate.rotate(args.jsonl, max_bytes=args.max_bytes, keep=args.keep)))


def cmd_journal_tail(args):
    print(json.dumps(journal_tail.tail_to_syslog(args.events_db, jsonl=args.jsonl)))


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=os.environ.get("AUDAPP_LOGLEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    p = argparse.ArgumentParser(prog="auditd-ioc-backup")
    sub = p.add_subparsers(dest="cmd", required=True)

    for name, fn, extra in (
        ("run",     cmd_run,     []),
        ("verify",  cmd_verify,  []),
    ):
        sp = sub.add_parser(name); sp.add_argument("--events-db", default=str(EVENTS_DB))
        sp.add_argument("--backup-dir", default=str(BACKUP_DIR)); sp.set_defaults(fn=fn)

    r = sub.add_parser("restore")
    r.add_argument("--events-db", default=str(EVENTS_DB))
    r.add_argument("--backup-dir", default=str(BACKUP_DIR))
    r.add_argument("--backup-path", default=None, help="path esplicito di un .db.gz, altrimenti l'ultimo")
    r.add_argument("--no-reset-cursors", action="store_true")
    r.add_argument("--yes", action="store_true", help="conferma esplicita, richiesta")
    r.set_defaults(fn=cmd_restore)

    rj = sub.add_parser("rotate-jsonl")
    rj.add_argument("--jsonl", default=str(ALERTS_JSONL))
    rj.add_argument("--max-bytes", type=int, default=10 * 1024 * 1024)
    rj.add_argument("--keep", type=int, default=10)
    rj.set_defaults(fn=cmd_rotate_jsonl)

    jt = sub.add_parser("journal-tail")
    jt.add_argument("--events-db", default=str(EVENTS_DB))
    jt.add_argument("--jsonl", default=str(ALERTS_JSONL))
    jt.set_defaults(fn=cmd_journal_tail)

    args = p.parse_args(argv)
    return args.fn(args) or 0


if __name__ == "__main__":
    sys.exit(main())
