"""Test M2: schema, cursori, ingestor NFLOG, retention, protezione disco.

Eseguire da repo root:
    cd ingestor && python3 -m unittest discover -v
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

# permetti `import auditd_ioc` quando lanciato da dentro ingestor/
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from auditd_ioc import cursors, db as dbmod, retention                        # noqa: E402
from auditd_ioc.schema import EVENTS_MIGRATIONS, IOCS_MIGRATIONS              # noqa: E402
from auditd_ioc.sources import nflog_json                                     # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"


class SchemaTests(unittest.TestCase):
    def _user_tables(self, con):
        # sqlite_sequence è auto-creato da AUTOINCREMENT, lo escludiamo
        return {r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()}

    def test_migrate_events_creates_tables(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "events.db"
            con = dbmod.open_db(p, "events")
            self.assertEqual(self._user_tables(con),
                             {"meta", "events", "alerts", "response_actions"})
            self.assertEqual(dbmod.meta_get(con, "schema_version"), str(len(EVENTS_MIGRATIONS)))
            con.close()

    def test_migrate_iocs_creates_tables(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "iocs.db"
            con = dbmod.open_db(p, "iocs")
            self.assertEqual(self._user_tables(con), {"meta", "iocs", "sources_log"})
            self.assertEqual(dbmod.meta_get(con, "schema_version"), str(len(IOCS_MIGRATIONS)))
            con.close()

    def test_migrate_is_idempotent(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "events.db"
            dbmod.open_db(p, "events").close()
            # seconda apertura non deve fallire né duplicare
            con = dbmod.open_db(p, "events")
            self.assertTrue(dbmod.quick_check(con))
            con.close()


class CursorTests(unittest.TestCase):
    def test_reads_only_new_lines(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.log"
            p.write_bytes(b"a\nb\n")
            it, cur = cursors.read_new_lines(p, cursors.Cursor(0, 0))
            lines = list(it)
            cur_after = cur
            for ln in lines:
                cur_after = cursors.advance(cur_after, ln)
            self.assertEqual(lines, [b"a\n", b"b\n"])
            # append e rilettura
            with p.open("ab") as f: f.write(b"c\n")
            it2, cur2 = cursors.read_new_lines(p, cur_after)
            self.assertEqual(list(it2), [b"c\n"])
            self.assertEqual(cur2.offset, 4)   # a+b = 4 byte

    def test_handles_partial_last_line(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.log"
            p.write_bytes(b"full\npartial_no_newline")
            it, cur = cursors.read_new_lines(p, cursors.Cursor(0, 0))
            got = list(it)
            self.assertEqual(got, [b"full\n"])    # la parziale viene lasciata al giro dopo

    def test_handles_rotation(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.log"
            p.write_bytes(b"old\n")
            it, cur = cursors.read_new_lines(p, cursors.Cursor(0, 0))
            cur_after = cur
            for ln in it:
                cur_after = cursors.advance(cur_after, ln)
            # rotazione: inode cambia
            p.unlink(); p.write_bytes(b"new line\n")
            it2, cur2 = cursors.read_new_lines(p, cur_after)
            got = list(it2)
            self.assertEqual(got, [b"new line\n"])
            self.assertNotEqual(cur2.inode, cur_after.inode)
            self.assertEqual(cur2.offset, 0)


class NflogIngestorTests(unittest.TestCase):
    def test_ingests_our_prefix_and_dedupes(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "audapp.json"
            src.write_bytes((FIXTURES / "nflog-sample.jsonl").read_bytes())
            dbp = Path(d) / "events.db"
            con = dbmod.open_db(dbp, "events")
            r1 = nflog_json.ingest(con, path=src)
            # 6 righe, 4 AUDAPP: valide, 1 OTHER:FOO scartata, 1 non-json → err
            self.assertEqual(r1["inserted"], 4)
            self.assertEqual(r1["errors"], 1)
            # secondo giro senza nuove righe: 0 letto
            r2 = nflog_json.ingest(con, path=src)
            self.assertEqual(r2["inserted"], 0)
            self.assertEqual(r2["read"], 0)
            # append di una riga duplicata: 1 letta, 0 inserite (UNIQUE)
            dup_line = (FIXTURES / "nflog-sample.jsonl").read_text().splitlines()[0] + "\n"
            with src.open("a") as f: f.write(dup_line)
            r3 = nflog_json.ingest(con, path=src)
            self.assertEqual(r3["read"], 1)
            self.assertEqual(r3["inserted"], 0)
            self.assertEqual(r3["duplicates"], 1)
            con.close()

    def test_rotation_between_runs(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "audapp.json"
            lines = (FIXTURES / "nflog-sample.jsonl").read_bytes().splitlines(keepends=True)
            # prima scrittura: solo le prime 3 righe
            src.write_bytes(b"".join(lines[:3]))
            dbp = Path(d) / "events.db"
            con = dbmod.open_db(dbp, "events")
            first = nflog_json.ingest(con, path=src)
            # righe 0,1,2 sono tutte AUDAPP valide → 3 inserite
            self.assertEqual(first["inserted"], 3)
            # rotazione: file sostituito con il resto, inode nuovo
            src.unlink()
            src.write_bytes(b"".join(lines[3:]))
            second = nflog_json.ingest(con, path=src)
            # riga 3: OTHER scartata; riga 4: non-json; riga 5: AUDAPP → 1 inserita, 1 error
            self.assertEqual(second["inserted"], 1)
            self.assertEqual(second["errors"], 1)
            con.close()

    def test_bad_line_doesnt_break_ingestor(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "a.json"
            src.write_bytes(b"not json\n{\"timestamp\":\"2026-12-20T00:00:00\",\"oob.prefix\":\"AUDAPP:OUT \",\"dest_ip\":\"1.2.3.4\"}\n")
            dbp = Path(d) / "events.db"
            con = dbmod.open_db(dbp, "events")
            r = nflog_json.ingest(con, path=src)
            self.assertEqual(r["errors"], 1)
            self.assertEqual(r["inserted"], 1)
            con.close()


class RetentionTests(unittest.TestCase):
    def _mk_events(self, con, ages_seconds):
        import hashlib
        now = time.time()
        for i, age in enumerate(ages_seconds):
            raw = f"raw-{i}-{age}"
            con.execute(
                "INSERT INTO events (ts, source, raw, raw_hash) VALUES (?, 'net', ?, ?)",
                (now - age, raw, hashlib.sha256(raw.encode()).hexdigest()),
            )

    def test_purge_events_by_age(self):
        with tempfile.TemporaryDirectory() as d:
            con = dbmod.open_db(Path(d) / "e.db", "events")
            self._mk_events(con, [1, 3600, 10*86400, 20*86400])  # ultimi 2 sono > 7 giorni
            n = retention.purge_events(con, keep_days=7)
            self.assertEqual(n, 2)
            left = con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            self.assertEqual(left, 2)
            con.close()

    def test_disk_limits_triggers_degraded_and_prunes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "e.db"
            con = dbmod.open_db(p, "events")
            self._mk_events(con, list(range(0, 1000)))        # 1000 righe
            # forzo max_db_bytes=1 → pressione sempre vera finché c'è qualcosa
            report = retention.enforce_disk_limits(con, p,
                                                   max_db_bytes=1,
                                                   min_free_ratio=0.0,
                                                   step_hours=1)
            self.assertTrue(report["degraded"])
            self.assertGreater(report["events_deleted"], 0)
            self.assertEqual(dbmod.meta_get(con, "health"), "degraded")
            con.close()


if __name__ == "__main__":
    unittest.main()
