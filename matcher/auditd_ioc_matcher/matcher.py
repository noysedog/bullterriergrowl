"""Core matcher: ATTACH iocs.db → events.db, SELECT eventi nuovi × IOC, UPSERT alerts, proposed response_actions.

Tutti i match sono fatti in SQL con un cursore `meta.matcher.last_event_id` → idempotente e incrementale.

Match types:
  - net   : events.dst_ip  ↔ iocs.value (type='ip')
  - net   : events.src_ip  ↔ iocs.value (type='ip')
  - dns   : events.domain  ↔ iocs.value (type='domain')  — include match sui genitori (sottodomini)
  - audit : events.sha256  ↔ iocs.value (type='sha256')

Alert dedup:
  dedup_key = sha256("<ioc_type>|<ioc_value>|<target>|<day>")
  dove `target` è il campo del match (dst_ip/src_ip/domain/sha256) e `day` è il giorno locale del match.
  Un secondo match dello stesso IOC sullo stesso target lo stesso giorno aumenta solo `count` e `last_seen`.
"""
from __future__ import annotations

import hashlib
import logging
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from . import severity
from .config import Allowlist, ResponsePolicy

log = logging.getLogger(__name__)

META_CURSOR = "matcher.last_event_id"
META_LAST_RUN = "matcher.last_run_at"
META_HEALTH = "health"


@dataclass
class MatchRow:
    """Risultato astratto di una query di match (sia tabelle `events` che `iocs`)."""
    event_id: int
    event_ts: float
    event_source: str
    target_kind: str        # 'dst_ip' | 'src_ip' | 'domain' | 'sha256'
    target_value: str
    ioc_type: str
    ioc_value: str
    ioc_class: str
    ioc_confidence: int
    ioc_sources: int


def _meta_get(con: sqlite3.Connection, key: str, default: str | None = None) -> str | None:
    row = con.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def _meta_set(con: sqlite3.Connection, key: str, value: str) -> None:
    con.execute("INSERT INTO meta(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))


def attach_iocs(con: sqlite3.Connection, iocs_path: str) -> None:
    """ATTACH iocs.db come schema `ioc`. Idempotente (ignora se già attached)."""
    try:
        con.execute("ATTACH DATABASE ? AS ioc", (iocs_path,))
    except sqlite3.OperationalError as e:
        if "already in use" not in str(e):
            raise


def ensure_v2_columns(con: sqlite3.Connection) -> None:
    """Self-upgrade: aggiunge target_kind/target_value ad alerts se mancanti.

    Resiste alla race condition fra ingestor (che applica la migration v2) e matcher (che la usa):
    se l'ingestor non è ancora passato dopo l'upgrade del package, il matcher applica le colonne lui.
    """
    cols = {r[1] for r in con.execute("PRAGMA table_info(alerts)").fetchall()}
    if "target_kind" not in cols:
        con.execute("ALTER TABLE alerts ADD COLUMN target_kind TEXT")
    if "target_value" not in cols:
        con.execute("ALTER TABLE alerts ADD COLUMN target_value TEXT")


def _dedup_key(ioc_type: str, ioc_value: str, target: str, ts_sec: float) -> str:
    day = time.strftime("%Y-%m-%d", time.localtime(ts_sec))
    raw = f"{ioc_type}|{ioc_value}|{target}|{day}".encode()
    return hashlib.sha256(raw).hexdigest()


def _query_matches(con: sqlite3.Connection, since_id: int, now: float) -> Iterable[MatchRow]:
    """4 query (ip-dst, ip-src, domain, sha256) con JOIN su ioc.iocs filtrando scaduti."""
    bind = {"since": since_id, "now": now}
    queries = [
        # dst_ip su eventi di rete
        ("""
         SELECT e.id, e.ts, e.source, e.dst_ip AS target, 'dst_ip' AS kind,
                i.type, i.value, i.class, i.confidence, i.sources
         FROM events e JOIN ioc.iocs i ON i.type = 'ip' AND i.value = e.dst_ip
         WHERE e.id > :since AND e.dst_ip IS NOT NULL AND e.source = 'net'
           AND (i.expires_at IS NULL OR i.expires_at > :now)
         """, "dst_ip"),
        # src_ip su eventi di rete
        ("""
         SELECT e.id, e.ts, e.source, e.src_ip AS target, 'src_ip' AS kind,
                i.type, i.value, i.class, i.confidence, i.sources
         FROM events e JOIN ioc.iocs i ON i.type = 'ip' AND i.value = e.src_ip
         WHERE e.id > :since AND e.src_ip IS NOT NULL AND e.source = 'net'
           AND (i.expires_at IS NULL OR i.expires_at > :now)
         """, "src_ip"),
        # dominio: match esatto + match sui genitori (per sottodomini)
        ("""
         SELECT e.id, e.ts, e.source, e.domain AS target, 'domain' AS kind,
                i.type, i.value, i.class, i.confidence, i.sources
         FROM events e JOIN ioc.iocs i ON i.type = 'domain'
           AND (e.domain = i.value OR e.domain LIKE '%.' || i.value)
         WHERE e.id > :since AND e.domain IS NOT NULL AND e.source = 'dns'
           AND (i.expires_at IS NULL OR i.expires_at > :now)
         """, "domain"),
        # sha256 eseguibili
        ("""
         SELECT e.id, e.ts, e.source, e.sha256 AS target, 'sha256' AS kind,
                i.type, i.value, i.class, i.confidence, i.sources
         FROM events e JOIN ioc.iocs i ON i.type = 'sha256' AND i.value = e.sha256
         WHERE e.id > :since AND e.sha256 IS NOT NULL AND e.source = 'audit'
           AND (i.expires_at IS NULL OR i.expires_at > :now)
         """, "sha256"),
    ]
    for sql, _ in queries:
        for row in con.execute(sql, bind).fetchall():
            yield MatchRow(
                event_id=row["id"], event_ts=row["ts"], event_source=row["source"],
                target_kind=row["kind"], target_value=row["target"],
                ioc_type=row["type"], ioc_value=row["value"], ioc_class=row["class"],
                ioc_confidence=row["confidence"], ioc_sources=row["sources"],
            )


def run_match(
    con: sqlite3.Connection,
    iocs_path: str,
    *,
    allowlist: Allowlist,
    response: ResponsePolicy,
    jsonl_path: Path | None = None,
) -> dict:
    """Esegue il matching incrementale.

    - Fissa la finestra: eventi con id > meta.matcher.last_event_id fino al MAX(id) attuale.
    - Per ogni match: UPSERT in alerts (dedup giornaliero), eventuale response_action 'proposed'.
    - Avanza il cursore solo DOPO una scrittura riuscita (atomica).
    - Scrive una riga in alerts.jsonl (append) per ogni alert nuovo o aggiornato, se jsonl_path dato.
    """
    now = time.time()
    ensure_v2_columns(con)
    attach_iocs(con, iocs_path)

    since = int(_meta_get(con, META_CURSOR, "0") or "0")
    row = con.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()
    upto = int(row[0]) if row else 0

    report = {"since_event_id": since, "upto_event_id": upto, "matches": 0,
              "new_alerts": 0, "updated_alerts": 0, "allowlisted": 0,
              "response_proposed": 0}
    if upto <= since:
        _meta_set(con, META_LAST_RUN, str(now))
        return report

    con.execute("BEGIN IMMEDIATE")
    try:
        for m in _query_matches(con, since, now):
            report["matches"] += 1
            if allowlist.contains(m.ioc_type, m.ioc_value) or \
               (m.target_kind in ("dst_ip", "src_ip") and allowlist.contains("ip", m.target_value)) or \
               (m.target_kind == "domain" and allowlist.contains("domain", m.target_value)):
                report["allowlisted"] += 1
                continue
            sev = severity.compute(m.ioc_class, m.ioc_confidence, m.ioc_sources)
            dedup = _dedup_key(m.ioc_type, m.ioc_value, m.target_value, m.event_ts)

            existing = con.execute(
                "SELECT id, count FROM alerts WHERE dedup_key = ?", (dedup,)).fetchone()
            if existing is None:
                cur = con.execute(
                    """INSERT INTO alerts
                       (ioc_type, ioc_value, ioc_class, ioc_confidence, ioc_sources,
                        event_id, severity, first_seen, last_seen, count, state, dedup_key,
                        target_kind, target_value)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'open', ?, ?, ?)""",
                    (m.ioc_type, m.ioc_value, m.ioc_class, m.ioc_confidence, m.ioc_sources,
                     m.event_id, sev, m.event_ts, m.event_ts, dedup,
                     m.target_kind, m.target_value))
                alert_id = cur.lastrowid
                report["new_alerts"] += 1
                _append_jsonl(jsonl_path, {
                    "event": "alert.new", "ts": now, "alert_id": alert_id, "severity": sev,
                    "ioc": {"type": m.ioc_type, "value": m.ioc_value,
                            "class": m.ioc_class, "confidence": m.ioc_confidence,
                            "sources": m.ioc_sources},
                    "target": {"kind": m.target_kind, "value": m.target_value},
                    "event_id": m.event_id, "event_ts": m.event_ts,
                })
            else:
                con.execute(
                    "UPDATE alerts SET last_seen = MAX(last_seen, ?), count = count + 1 "
                    "WHERE id = ?", (m.event_ts, existing["id"]))
                alert_id = existing["id"]
                report["updated_alerts"] += 1

            # response_actions (proposed) — nessuna esecuzione in prima versione
            if response.mode != "off" and m.target_kind in ("dst_ip", "src_ip", "domain"):
                action = "sinkhole_domain" if m.target_kind == "domain" else "drop_ip"
                # dedup: non duplicare se già una 'proposed' sullo stesso target negli ultimi 24h
                dup = con.execute(
                    "SELECT 1 FROM response_actions WHERE alert_id = ? AND action = ? "
                    "AND state = 'proposed' AND proposed_at > ?",
                    (alert_id, action, now - 86400)).fetchone()
                if not dup:
                    con.execute(
                        """INSERT INTO response_actions
                           (alert_id, action, target, ttl_sec, state, reason, proposed_at)
                           VALUES (?, ?, ?, ?, 'proposed', ?, ?)""",
                        (alert_id, action, m.target_value, response.default_ttl_sec,
                         f"auto-proposed by matcher (mode={response.mode})", now))
                    report["response_proposed"] += 1

        _meta_set(con, META_CURSOR, str(upto))
        _meta_set(con, META_LAST_RUN, str(now))
        con.execute("COMMIT")
    except Exception:
        if con.in_transaction:
            con.execute("ROLLBACK")
        raise
    return report


def _append_jsonl(path: Path | None, record: dict) -> None:
    if path is None:
        return
    import json
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


# ────────── test IOC injection ──────────
def inject_test_ioc(iocs_con: sqlite3.Connection, value: str, typ: str = "ip") -> int:
    """Inserisce un IOC di test con confidence 95 e 2 sources (→ severity alta) per smoke-test."""
    now = time.time()
    cur = iocs_con.execute(
        """INSERT INTO iocs (type, value, class, confidence, sources,
                             first_seen, last_seen, expires_at, synced_at, malware, tags)
           VALUES (?, ?, 'malicious', 95, 2, ?, ?, ?, ?, 'TEST', '["test"]')
           ON CONFLICT(type, value) DO UPDATE SET confidence = 95, sources = 2,
             last_seen = excluded.last_seen, expires_at = excluded.expires_at""",
        (typ, value, now, now, now + 3600, now))
    return cur.lastrowid or 0
