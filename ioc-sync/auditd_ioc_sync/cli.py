"""CLI: auditd-ioc-sync {run|status|test-sources}"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from . import keys, storage, sync
from .sources.feodo import FeodoSource
from .sources.threatfox import ThreatfoxSource
from .sources.urlhaus import UrlhausSource

DEFAULT_DB = Path(os.environ.get("AUDAPP_DATA", "/var/lib/auditd-applet")) / "iocs.db"


def _build_sources() -> list:
    ks = keys.load_keys()
    abuse_key = ks.get("abuse") or ks.get("abuse.ch")
    if not abuse_key:
        raise RuntimeError("manca chiave 'abuse:' in ioc-source.conf")
    return [
        UrlhausSource(auth_key=abuse_key),
        ThreatfoxSource(auth_key=abuse_key),
        FeodoSource(),
    ]


def cmd_run(args):
    con = storage.open_db(args.db)
    try:
        sources = _build_sources()
        report = sync.run(con, sources)
        print(json.dumps(report, default=str))
    finally:
        con.close()


def cmd_status(args):
    con = storage.open_db(args.db)
    try:
        total = con.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
        by_type = {r[0]: r[1] for r in con.execute(
            "SELECT type, COUNT(*) FROM iocs GROUP BY type")}
        by_source = {r[0]: r[1] for r in con.execute(
            "SELECT feed, COUNT(DISTINCT ioc_id) FROM sources_log GROUP BY feed")}
        meta = {r["key"]: r["value"] for r in con.execute(
            "SELECT key, value FROM meta WHERE key LIKE 'sync.%'")}
        print(json.dumps({"total": total, "by_type": by_type, "by_feed": by_source, "meta": meta}))
    finally:
        con.close()


def cmd_test_sources(args):
    """Fetch da ciascuna sorgente, limitato, SENZA toccare il db. Serve a validare chiave e rete."""
    ks = keys.load_keys(path=args.key_file) if args.key_file else keys.load_keys()
    abuse = ks.get("abuse") or ks.get("abuse.ch") or ""
    out = {}
    for name, factory in [
        ("urlhaus", lambda: UrlhausSource(abuse, limit=3)),
        ("threatfox", lambda: ThreatfoxSource(abuse, days=1)),
        ("feodo", lambda: FeodoSource()),
    ]:
        try:
            src = factory()
            got = list(src.fetch())
            out[name] = {"fetched": len(got), "sample": [
                {"type": g.type, "value": g.value, "conf": g.confidence,
                 "malware": g.malware} for g in got[:3]
            ]}
        except Exception as e:
            out[name] = {"error": str(e)}
    print(json.dumps(out, indent=2, default=str))


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=os.environ.get("AUDAPP_LOGLEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    p = argparse.ArgumentParser(prog="auditd-ioc-sync")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, fn in (("run", cmd_run), ("status", cmd_status)):
        sp = sub.add_parser(name)
        sp.add_argument("--db", default=str(DEFAULT_DB))
        sp.set_defaults(fn=fn)
    t = sub.add_parser("test-sources")
    t.add_argument("--key-file", default=None,
                   help="file chiavi; default: $AUDAPP_IOC_KEY_FILE o /etc/auditd-applet/ioc-source.conf")
    t.set_defaults(fn=cmd_test_sources)
    args = p.parse_args(argv)
    return args.fn(args) or 0


if __name__ == "__main__":
    sys.exit(main())
