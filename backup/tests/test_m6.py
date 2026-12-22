"""Test M6: backup giornaliero, integrità rifiutata, verify, restore non-destructive, jsonl rotate.

Lanciare da backup/:
    python3 -m unittest discover -s tests -t . -v
"""
from __future__ import annotations

import gzip
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backup"))
sys.path.insert(0, str(ROOT / "ingestor"))

from auditd_ioc.schema import EVENTS_MIGRATIONS                               # noqa: E402
from auditd_ioc_backup import backup as bk, jsonl_rotate, restore as rst      # noqa: E402


def _mk_events_db(path: Path) -> None:
    con = sqlite3.connect(str(path))
    for sql in EVENTS_MIGRATIONS:
        con.executescript(sql)
    con.execute("INSERT INTO meta(key,value) VALUES('schema_version','1')")
    now = time.time()
    con.execute("INSERT INTO events (ts, source, raw, raw_hash) VALUES (?,'net','r1','h1')", (now,))
    con.commit(); con.close()


class BackupTests(unittest.TestCase):
    def test_run_backup_creates_daily_and_verifies(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "events.db"; _mk_events_db(src)
            out = Path(d) / "bk"
            rep = bk.run_backup(str(src), str(out))
            self.assertEqual(len(rep["created"]), 1 + (1 if bk._is_weekly_slot() else 0))
            self.assertIsNone(rep["rejected"])
            daily = list(out.glob(bk.DAILY_PREFIX + "*.db.gz"))
            self.assertEqual(len(daily), 1)
            # verify ritorna ok
            v = bk.verify_latest(str(out))
            self.assertTrue(v["ok"], v)

    def test_run_backup_rotates_past_keep(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "events.db"; _mk_events_db(src)
            out = Path(d) / "bk"; out.mkdir()
            # creo KEEP_DAILY+3 file finti giornalieri
            for i in range(bk.KEEP_DAILY + 3):
                fake = out / f"{bk.DAILY_PREFIX}fake-{i:03d}.db.gz"
                fake.write_bytes(b"\x1f\x8b\x08\x00")             # header gzip vuoto
                os.utime(fake, (time.time() - (bk.KEEP_DAILY + 3 - i) * 86400,) * 2)
            n = bk._rotate(out, bk.DAILY_PREFIX, bk.KEEP_DAILY)
            self.assertEqual(n, 3)
            remaining = list(out.glob(bk.DAILY_PREFIX + "*.db.gz"))
            self.assertEqual(len(remaining), bk.KEEP_DAILY)

    def test_backup_rejects_corrupt_source(self):
        """Backup DALLA sorgente corrotta: la copia via Backup API comunque riesce
        (sqlite copia blocchi), ma integrity_check sulla copia fallisce → report `rejected` valorizzato
        e nessun file resta in out dir."""
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "events.db"; _mk_events_db(src)
            # corrompo la sorgente: sovrascrivo header con garbage mantenendo dimensione
            with src.open("r+b") as f:
                f.seek(0)
                f.write(b"GARBAGE_HEADER_HERE")
            out = Path(d) / "bk"
            try:
                rep = bk.run_backup(str(src), str(out))
            except sqlite3.DatabaseError:
                # anche questo esito è accettabile: la sorgente è troppo rotta per la Backup API
                return
            # se non ha sollevato, deve aver rifiutato
            self.assertIsNotNone(rep["rejected"])
            self.assertFalse(list(out.glob(bk.DAILY_PREFIX + "*.db.gz")))


class RestoreTests(unittest.TestCase):
    def test_restore_preserves_old_as_corrupt(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "events.db"; _mk_events_db(src)
            out = Path(d) / "bk"
            bk.run_backup(str(src), str(out))
            # simula corruzione della sorgente
            src.write_bytes(b"GARBAGE-NOT-SQLITE")
            rep = rst.restore(str(src), backup_dir=str(out))
            self.assertTrue(rep["restored"], rep)
            # un file *.corrupt-* deve esistere accanto
            corrupts = list(src.parent.glob(src.name + ".corrupt-*"))
            self.assertEqual(len(corrupts), 1)
            # il nuovo events.db deve essere un db valido
            con = sqlite3.connect(str(src))
            rows = con.execute("SELECT COUNT(*) FROM events").fetchone()
            con.close()
            self.assertGreaterEqual(rows[0], 1)

    def test_restore_resets_cursors(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "events.db"; _mk_events_db(src)
            # imposta cursori fasulli
            con = sqlite3.connect(str(src))
            con.execute("INSERT INTO meta(key,value) VALUES('cursor.nflog_json','{\"inode\":9,\"offset\":999}')")
            con.execute("INSERT INTO meta(key,value) VALUES('cursor.auditd','{\"inode\":8,\"offset\":888}')")
            con.commit(); con.close()
            out = Path(d) / "bk"
            bk.run_backup(str(src), str(out))
            src.write_bytes(b"GARBAGE")
            rep = rst.restore(str(src), backup_dir=str(out))
            self.assertTrue(rep["restored"], rep)
            con = sqlite3.connect(str(src))
            got = {r[0]: r[1] for r in con.execute(
                "SELECT key,value FROM meta WHERE key IN ('cursor.nflog_json','cursor.auditd','health','restored_from')")}
            con.close()
            self.assertEqual(got["cursor.nflog_json"], "")
            self.assertEqual(got["cursor.auditd"], "")
            self.assertEqual(got["health"], "ok")
            self.assertTrue(got["restored_from"].endswith(".db.gz"))

    def test_restore_rejects_corrupt_backup(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "events.db"; _mk_events_db(src)
            out = Path(d) / "bk"; out.mkdir()
            # scrivi un backup finto rotto
            bad = out / f"{bk.DAILY_PREFIX}bad-20260101-0000.db.gz"
            with gzip.open(bad, "wb") as f:
                f.write(b"NOT A REAL SQLITE DB")
            rep = rst.restore(str(src), backup_dir=str(out))
            self.assertFalse(rep["restored"])
            self.assertIn("integrity", rep.get("reason", ""))
            # src non deve essere stato toccato
            self.assertTrue(src.exists())


class JsonlRotateTests(unittest.TestCase):
    def test_rotates_when_over_max(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "alerts.jsonl"
            p.write_bytes(b"x" * 4096)
            rep = jsonl_rotate.rotate(p, max_bytes=100, keep=5)
            self.assertTrue(rep["rotated"])
            self.assertEqual(p.stat().st_size, 0)        # troncato, inode preservato
            gzs = list(Path(d).glob("alerts.jsonl.*.gz"))
            self.assertEqual(len(gzs), 1)

    def test_does_not_rotate_when_small(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "alerts.jsonl"
            p.write_bytes(b"small")
            rep = jsonl_rotate.rotate(p, max_bytes=1024, keep=5)
            self.assertFalse(rep["rotated"])
            self.assertEqual(p.stat().st_size, 5)

    def test_rotate_respects_keep(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "alerts.jsonl"
            # pre-popola 5 archivi fittizi + crea file > max
            for i in range(5):
                arc = p.with_name(f"alerts.jsonl.old-{i}.gz")
                arc.write_bytes(b"\x1f\x8b\x08\x00")
                os.utime(arc, (time.time() - (10 - i) * 60,) * 2)
            p.write_bytes(b"y" * 4096)
            rep = jsonl_rotate.rotate(p, max_bytes=100, keep=3)
            self.assertTrue(rep["rotated"])
            # keep=3 → tiene 3 totali (incluso il nuovo gz); rimuove 5+1-3 = 3
            self.assertEqual(rep["removed"], 3)
            left = sorted(p.parent.glob("alerts.jsonl.*.gz"))
            self.assertEqual(len(left), 3)


if __name__ == "__main__":
    unittest.main()
