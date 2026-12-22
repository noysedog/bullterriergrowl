"""Test M4: severity, allowlist, config, matcher core (IP / dominio con sottodominio / sha256,
dedup, allowlist, IOC scaduti ignorati, idempotenza del cursore), snapshot atomico.

Lanciare da matcher/:
    python3 -m unittest discover -s tests -t . -v
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "matcher"))
sys.path.insert(0, str(ROOT / "ingestor"))

from auditd_ioc.schema import EVENTS_MIGRATIONS, IOCS_MIGRATIONS          # noqa: E402
from auditd_ioc_matcher import config, matcher, severity, snapshot        # noqa: E402


def _connect(path: Path, migrations) -> sqlite3.Connection:
    con = sqlite3.connect(str(path), timeout=5, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    for sql in migrations:
        con.executescript(sql)
    con.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('schema_version','1')")
    return con


def _insert_event(con, **kw):
    cols = list(kw.keys())
    ph = ",".join(["?"] * len(cols))
    raw = str(kw)
    rh = hashlib.sha256(raw.encode()).hexdigest()
    kw.setdefault("raw", raw); kw.setdefault("raw_hash", rh)
    cols = list(kw.keys()); ph = ",".join(["?"] * len(cols))
    con.execute(f"INSERT INTO events ({','.join(cols)}) VALUES ({ph})", tuple(kw.values()))


def _insert_ioc(con, type, value, cls="malicious", conf=90, sources=2,
                expires_at=None, synced_at=None):
    con.execute(
        """INSERT INTO iocs (type, value, class, confidence, sources,
                             first_seen, last_seen, expires_at, synced_at, malware, tags)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'test', NULL)""",
        (type, value, cls, conf, sources,
         time.time() - 3600, time.time() - 60, expires_at,
         synced_at or time.time()))


# ───── severity ─────
class SeverityTests(unittest.TestCase):
    def test_alta_needs_malicious_80_and_2_sources(self):
        self.assertEqual(severity.compute("malicious", 85, 2), 2)
        self.assertEqual(severity.compute("malicious", 85, 1), 1)      # fonte singola
        self.assertEqual(severity.compute("malicious", 79, 2), 1)      # conf sotto 80
    def test_bassa_for_suspicious_or_low_confidence(self):
        self.assertEqual(severity.compute("suspicious", 95, 3), 0)
        self.assertEqual(severity.compute("anonymizer", 90, 5), 0)
        self.assertEqual(severity.compute("malicious", 40, 5), 0)


# ───── config ─────
class ConfigTests(unittest.TestCase):
    def test_allowlist_parses_and_matches_parents(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
            f.write("# commento\ndomain github.com\nip 8.8.8.8\n invalid line\nsha256 " + "a"*64 + "\n")
            fn = f.name
        a = config.load_allowlist(fn)
        self.assertTrue(a.contains("ip", "8.8.8.8"))
        self.assertTrue(a.contains("domain", "github.com"))
        self.assertTrue(a.contains("domain", "sub.deep.github.com"))     # match su genitore
        self.assertFalse(a.contains("domain", "notgithub.com"))
        self.assertTrue(a.contains("sha256", "a"*64))
        os.unlink(fn)

    def test_response_policy_defaults_off(self):
        self.assertEqual(config.load_response_policy("/nonexistent/path").mode, "off")

    def test_response_policy_accepts_dry_run(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
            f.write("[response]\nmode = dry-run\nmin_severity = media\ndefault_ttl_sec = 3600\n")
            fn = f.name
        p = config.load_response_policy(fn)
        self.assertEqual(p.mode, "dry-run")
        self.assertEqual(p.min_severity, "media")
        self.assertEqual(p.default_ttl_sec, 3600)
        os.unlink(fn)


# ───── matcher ─────
class MatcherTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.events_p = Path(self.d) / "events.db"
        self.iocs_p = Path(self.d) / "iocs.db"
        self.econ = _connect(self.events_p, EVENTS_MIGRATIONS)
        self.icon = _connect(self.iocs_p, IOCS_MIGRATIONS)

    def tearDown(self):
        self.econ.close(); self.icon.close()
        import shutil; shutil.rmtree(self.d, ignore_errors=True)

    def _run(self, allow=config.Allowlist(), resp=config.ResponsePolicy()):
        return matcher.run_match(self.econ, str(self.iocs_p), allowlist=allow, response=resp)

    def test_ip_dst_match_creates_alert(self):
        _insert_ioc(self.icon, "ip", "203.0.113.9", conf=95, sources=2)
        _insert_event(self.econ, ts=time.time(), source="net", direction="out",
                      dst_ip="203.0.113.9")
        rep = self._run()
        self.assertEqual(rep["matches"], 1)
        self.assertEqual(rep["new_alerts"], 1)
        row = self.econ.execute(
            "SELECT severity, ioc_value, target_kind, target_value FROM alerts").fetchone()
        self.assertEqual(row["severity"], 2)             # alta
        self.assertEqual(row["ioc_value"], "203.0.113.9")
        self.assertEqual(row["target_kind"], "dst_ip")
        self.assertEqual(row["target_value"], "203.0.113.9")

    def test_double_event_increments_count_not_duplicate(self):
        _insert_ioc(self.icon, "ip", "203.0.113.9", conf=95, sources=2)
        now = time.time()
        _insert_event(self.econ, ts=now, source="net", dst_ip="203.0.113.9")
        _insert_event(self.econ, ts=now+1, source="net", dst_ip="203.0.113.9")
        rep = self._run()
        self.assertEqual(rep["new_alerts"], 1)
        self.assertEqual(rep["updated_alerts"], 1)
        row = self.econ.execute("SELECT count FROM alerts").fetchone()
        self.assertEqual(row["count"], 2)

    def test_domain_matches_subdomain(self):
        _insert_ioc(self.icon, "domain", "evil.example.net", conf=90, sources=2)
        _insert_event(self.econ, ts=time.time(), source="dns",
                      domain="sub.deeper.evil.example.net", qtype="A")
        rep = self._run()
        self.assertEqual(rep["new_alerts"], 1)
        row = self.econ.execute("SELECT ioc_value, target_kind, target_value FROM alerts").fetchone()
        self.assertEqual(row["ioc_value"], "evil.example.net")
        self.assertEqual(row["target_kind"], "domain")
        self.assertEqual(row["target_value"], "sub.deeper.evil.example.net")  # il sottodominio originale

    def test_allowlist_blocks_alert(self):
        _insert_ioc(self.icon, "domain", "github.com", conf=95, sources=2)
        _insert_event(self.econ, ts=time.time(), source="dns",
                      domain="raw.githubusercontent.com", qtype="A")
        _insert_event(self.econ, ts=time.time(), source="dns",
                      domain="sub.github.com", qtype="A")
        allow = config.Allowlist(entries={("domain", "github.com")})
        rep = self._run(allow=allow)
        self.assertEqual(rep["allowlisted"], 1)          # sub.github.com
        # raw.githubusercontent.com NON è coperto dall'allowlist (github.com ≠ githubusercontent.com)
        self.assertEqual(self.econ.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 0)

    def test_expired_iocs_ignored(self):
        _insert_ioc(self.icon, "ip", "203.0.113.9", conf=95, sources=2,
                    expires_at=time.time() - 60)       # già scaduto
        _insert_event(self.econ, ts=time.time(), source="net", dst_ip="203.0.113.9")
        rep = self._run()
        self.assertEqual(rep["matches"], 0)
        self.assertEqual(self.econ.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 0)

    def test_cursor_is_incremental(self):
        _insert_ioc(self.icon, "ip", "203.0.113.9", conf=95, sources=2)
        _insert_event(self.econ, ts=time.time(), source="net", dst_ip="203.0.113.9")
        self._run()
        # un secondo run senza nuovi eventi non deve creare alert nuovi
        rep2 = self._run()
        self.assertEqual(rep2["matches"], 0)

    def test_response_action_proposed_only(self):
        _insert_ioc(self.icon, "ip", "203.0.113.9", conf=95, sources=2)
        _insert_event(self.econ, ts=time.time(), source="net", dst_ip="203.0.113.9")
        self._run(resp=config.ResponsePolicy(mode="dry-run"))
        row = self.econ.execute("SELECT state, action, target FROM response_actions").fetchone()
        self.assertEqual(row["state"], "proposed")
        self.assertEqual(row["action"], "drop_ip")
        self.assertEqual(row["target"], "203.0.113.9")

    def test_sha256_match_from_audit(self):
        h = "b" * 64
        _insert_ioc(self.icon, "sha256", h, conf=95, sources=2)
        _insert_event(self.econ, ts=time.time(), source="audit", sha256=h,
                      proc="malware", exe_path="/tmp/x")
        rep = self._run()
        self.assertEqual(rep["new_alerts"], 1)


# ───── snapshot ─────
class SelfUpgradeTests(unittest.TestCase):
    """La migration v2 (target_kind/target_value) deve applicarsi anche se il db è a v1."""
    def test_ensure_v2_columns_is_self_healing(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "e.db"
            # bootstrap SOLO v1
            con = sqlite3.connect(str(p), timeout=5, isolation_level=None)
            con.row_factory = sqlite3.Row
            con.executescript(EVENTS_MIGRATIONS[0])  # solo v1
            cols_before = {r[1] for r in con.execute("PRAGMA table_info(alerts)").fetchall()}
            self.assertNotIn("target_kind", cols_before)
            # ora la self-upgrade aggiunge le colonne
            matcher.ensure_v2_columns(con)
            cols_after = {r[1] for r in con.execute("PRAGMA table_info(alerts)").fetchall()}
            self.assertIn("target_kind", cols_after)
            self.assertIn("target_value", cols_after)
            # idempotente
            matcher.ensure_v2_columns(con)
            con.close()


class SnapshotTests(unittest.TestCase):
    def test_build_and_atomic_write(self):
        with tempfile.TemporaryDirectory() as d:
            econ = _connect(Path(d) / "e.db", EVENTS_MIGRATIONS)
            icon = _connect(Path(d) / "i.db", IOCS_MIGRATIONS)
            now = time.time()
            econ.execute(
                """INSERT INTO alerts (ioc_type, ioc_value, ioc_class, ioc_confidence, ioc_sources,
                   severity, first_seen, last_seen, count, dedup_key, target_kind, target_value)
                   VALUES ('ip', '203.0.113.9', 'malicious', 95, 2, 2, ?, ?, 1, 'k1',
                           'dst_ip', '203.0.113.9')""",
                (now, now))
            econ.execute("INSERT INTO meta(key,value) VALUES('matcher.last_run_at', ?)",
                         (str(now),))
            icon.execute("INSERT INTO meta(key,value) VALUES('sync.last_success', ?)",
                         (str(now),))
            snap = snapshot.build(econ, icon)
            self.assertEqual(snap["schema"], snapshot.SCHEMA_ID)
            self.assertEqual(snap["counts"], {"alta": 1, "media": 0, "bassa": 0})
            self.assertEqual(snap["new_urgent"], 1)
            self.assertEqual(snap["health"], "ok")
            # target esposto nel payload
            self.assertEqual(snap["alerts"][0]["target"],
                             {"kind": "dst_ip", "value": "203.0.113.9"})
            # atomico: tmp non resta
            dest = Path(d) / "out" / "snapshot.json"
            snapshot.write_atomic(snap, dest)
            self.assertTrue(dest.exists())
            self.assertFalse((dest.with_name(dest.name + ".tmp")).exists())
            # leggibile come JSON
            loaded = json.loads(dest.read_text())
            self.assertEqual(loaded["schema"], snapshot.SCHEMA_ID)
            econ.close(); icon.close()


if __name__ == "__main__":
    unittest.main()
