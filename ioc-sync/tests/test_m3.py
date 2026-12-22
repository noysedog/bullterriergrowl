"""Test M3: normalizzazione, parsing per sorgente, upsert con aggregazione fonti, orchestrator.

HTTP è monkeypatchato: nessuna richiesta reale verso abuse.ch durante i test.
Lanciare da `ioc-sync/`:
    python3 -m unittest discover -s tests -t . -v
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
# serve lo schema iocs.db di M2:
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "ingestor"))

from auditd_ioc.schema import IOCS_MIGRATIONS                            # noqa: E402
from auditd_ioc_sync import http as httpmod, normalize, storage, sync    # noqa: E402
from auditd_ioc_sync.base import IOC                                     # noqa: E402
from auditd_ioc_sync.sources.feodo import FeodoSource                    # noqa: E402
from auditd_ioc_sync.sources.threatfox import ThreatfoxSource            # noqa: E402
from auditd_ioc_sync.sources.urlhaus import UrlhausSource                # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"


def _bootstrap_iocs_db(path: Path) -> sqlite3.Connection:
    con = storage.connect(str(path))
    for sql in IOCS_MIGRATIONS:
        con.executescript(sql)
    con.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('schema_version', '1')")
    return con


def _mock_response(payload) -> httpmod.Response:
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return httpmod.Response(status=200, headers={"x-ratelimit-remaining": "99999"}, body=body)


# ────────── normalize ──────────
class NormalizeTests(unittest.TestCase):
    def test_ip_pub_ok_priv_rejected(self):
        self.assertEqual(normalize.normalize_ip("203.0.113.9"), "203.0.113.9")
        self.assertEqual(normalize.normalize_ip("203.0.113.9:443"), "203.0.113.9")
        self.assertIsNone(normalize.normalize_ip("192.168.1.1"))
        self.assertIsNone(normalize.normalize_ip("127.0.0.1"))
        self.assertIsNone(normalize.normalize_ip("169.254.0.1"))
        self.assertIsNone(normalize.normalize_ip("not-ip"))

    def test_domain(self):
        self.assertEqual(normalize.normalize_domain("Evil.Example.NET."), "evil.example.net")
        self.assertIsNone(normalize.normalize_domain("bad.local"))
        self.assertIsNone(normalize.normalize_domain("203.0.113.1"))
        self.assertIsNone(normalize.normalize_domain("no-tld"))
        self.assertEqual(normalize.normalize_domain("a.b.example.com:443"), "a.b.example.com")

    def test_hash(self):
        ok = "a" * 64
        self.assertEqual(normalize.normalize_hash(ok.upper(), "sha256"), ok)
        self.assertIsNone(normalize.normalize_hash("short", "sha256"))
        self.assertIsNone(normalize.normalize_hash("g" * 64, "sha256"))

    def test_domain_from_url(self):
        self.assertEqual(normalize.domain_from_url("https://X.Example.com/path"), "x.example.com")
        self.assertIsNone(normalize.domain_from_url("http://127.0.0.1/"))


# ────────── sources (HTTP mockato) ──────────
class SourcesTests(unittest.TestCase):
    def _load(self, name):
        return json.loads((FIXTURES / name).read_text())

    @patch.object(httpmod, "request")
    def test_urlhaus_filters_private_and_local(self, mreq):
        mreq.return_value = _mock_response(self._load("urlhaus.json"))
        iocs = list(UrlhausSource("k").fetch())
        # 4 record in fixture: 1 dominio ok, 1 IP pubblico offline → conf 50, 1 IP privato → scartato, 1 .local → scartato
        self.assertEqual(len(iocs), 2)
        by_val = {i.value: i for i in iocs}
        self.assertEqual(by_val["malicious.example.com"].type, "domain")
        self.assertEqual(by_val["malicious.example.com"].confidence, 90)
        self.assertEqual(by_val["203.0.113.5"].type, "ip")
        self.assertEqual(by_val["203.0.113.5"].confidence, 50)

    @patch.object(httpmod, "request")
    def test_threatfox_types_and_private_reject(self, mreq):
        mreq.return_value = _mock_response(self._load("threatfox.json"))
        iocs = list(ThreatfoxSource("k").fetch())
        # 6 record: domain ok, ip:port ok, sha256 ok, bad hash scart, url→dominio ok, ip privato scart
        self.assertEqual(len(iocs), 4)
        types = sorted(i.type for i in iocs)
        self.assertEqual(types, ["domain", "domain", "ip", "sha256"])
        conf = {i.value: i.confidence for i in iocs}
        self.assertEqual(conf["evil.example.net"], 90)
        self.assertEqual(conf["203.0.113.9"], 80)

    @patch.object(httpmod, "request")
    def test_feodo_filters_local(self, mreq):
        mreq.return_value = _mock_response(self._load("feodo.json"))
        iocs = list(FeodoSource().fetch())
        # 3 in fixture: 2 IP pubblici (online/offline), 1 loopback scartato
        self.assertEqual(len(iocs), 2)
        online = next(i for i in iocs if i.confidence == 100)
        self.assertEqual(online.value, "203.0.113.9")
        self.assertIsNone(online.expires_at)
        offline = next(i for i in iocs if i.confidence == 20)
        self.assertEqual(offline.value, "198.51.100.4")
        self.assertIsNotNone(offline.expires_at)

    @patch.object(httpmod, "request")
    def test_urlhaus_bad_status_raises(self, mreq):
        mreq.return_value = _mock_response({"query_status": "api_error"})
        with self.assertRaises(RuntimeError):
            list(UrlhausSource("k").fetch())


# ────────── storage upsert ──────────
class StorageTests(unittest.TestCase):
    def test_open_db_creates_schema_on_empty_file(self):
        """storage.open_db deve essere self-bootstrapping (fix bug reale: iocs.db vuoto in prod)."""
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "iocs.db"
            # file nemmeno esistente
            con = storage.open_db(str(path))
            tables = {r[0] for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()}
            self.assertEqual(tables, {"meta", "iocs", "sources_log"})
            # upsert immediato deve funzionare
            r = storage.upsert_batch(con, "feed.a", [IOC("ip", "203.0.113.9")])
            self.assertEqual(r["inserted"], 1)
            con.close()
            # secondo open sullo stesso file: idempotente
            con = storage.open_db(str(path))
            n = con.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
            self.assertEqual(n, 1)
            con.close()

    def test_upsert_aggregates_sources_and_takes_max_confidence(self):
        with tempfile.TemporaryDirectory() as d:
            con = _bootstrap_iocs_db(Path(d) / "iocs.db")
            # due feed diversi, stesso IP → sources=2, confidence = max
            now = time.time()
            r1 = storage.upsert_batch(con, "feed.a", [
                IOC("ip", "203.0.113.9", confidence=70, last_seen=now),
            ])
            r2 = storage.upsert_batch(con, "feed.b", [
                IOC("ip", "203.0.113.9", confidence=95, last_seen=now),
            ])
            self.assertEqual(r1["inserted"], 1)
            self.assertEqual(r2["updated"], 1)
            row = con.execute("SELECT confidence, sources FROM iocs WHERE value='203.0.113.9'").fetchone()
            self.assertEqual(row["confidence"], 95)
            self.assertEqual(row["sources"], 2)
            con.close()

    def test_expire_old_removes_past_expiry(self):
        with tempfile.TemporaryDirectory() as d:
            con = _bootstrap_iocs_db(Path(d) / "iocs.db")
            past = time.time() - 86400
            storage.upsert_batch(con, "feed.a", [
                IOC("ip", "203.0.113.9", expires_at=past),
                IOC("ip", "198.51.100.4"),                # expires_at None → mai scade
            ])
            n = storage.expire_old(con)
            self.assertEqual(n, 1)
            left = [r[0] for r in con.execute("SELECT value FROM iocs").fetchall()]
            self.assertEqual(left, ["198.51.100.4"])
            con.close()


# ────────── orchestrator ──────────
class SyncRunTests(unittest.TestCase):
    class _FakeSrc:
        def __init__(self, name, items, raise_exc=None):
            self.name = name; self._items = items; self._exc = raise_exc
        def fetch(self):
            if self._exc: raise self._exc
            return iter(self._items)

    def test_run_all_ok(self):
        with tempfile.TemporaryDirectory() as d:
            con = _bootstrap_iocs_db(Path(d) / "iocs.db")
            srcs = [
                self._FakeSrc("f1", [IOC("ip", "203.0.113.9", confidence=70)]),
                self._FakeSrc("f2", [IOC("ip", "203.0.113.9", confidence=80),
                                     IOC("ip", "198.51.100.4", confidence=50)]),
            ]
            report = sync.run(con, srcs)
            self.assertFalse(report["all_failed"])
            self.assertEqual(report["feeds"]["f1"]["inserted"], 1)
            self.assertEqual(report["feeds"]["f2"]["updated"], 1)
            # 203.0.113.9 ha 2 sources, 198.51.100.4 ne ha 1
            row = con.execute("SELECT value, sources FROM iocs ORDER BY value").fetchall()
            self.assertEqual([(r[0], r[1]) for r in row],
                             [("198.51.100.4", 1), ("203.0.113.9", 2)])
            con.close()

    def test_run_one_source_fails_others_proceed(self):
        with tempfile.TemporaryDirectory() as d:
            con = _bootstrap_iocs_db(Path(d) / "iocs.db")
            srcs = [
                self._FakeSrc("broken", [], raise_exc=RuntimeError("boom")),
                self._FakeSrc("ok", [IOC("ip", "203.0.113.9")]),
            ]
            report = sync.run(con, srcs)
            self.assertFalse(report["all_failed"])
            self.assertIn("error", report["feeds"]["broken"])
            self.assertEqual(report["feeds"]["ok"]["inserted"], 1)
            con.close()

    def test_run_all_fail_leaves_data_untouched(self):
        with tempfile.TemporaryDirectory() as d:
            con = _bootstrap_iocs_db(Path(d) / "iocs.db")
            # pre-popola
            storage.upsert_batch(con, "feed.pre", [IOC("ip", "203.0.113.9")])
            srcs = [
                self._FakeSrc("x", [], raise_exc=RuntimeError("down")),
                self._FakeSrc("y", [], raise_exc=RuntimeError("down")),
            ]
            report = sync.run(con, srcs)
            self.assertTrue(report["all_failed"])
            left = con.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
            self.assertEqual(left, 1)
            con.close()


if __name__ == "__main__":
    unittest.main()
