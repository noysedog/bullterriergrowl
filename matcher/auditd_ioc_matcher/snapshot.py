"""Snapshot JSON: unico contratto fra matcher e applet.

Scrittura atomica: file tmp + os.replace() → l'applet non vede mai un file a metà.
Contenuto:
  - schema: "auditd-applet.snapshot/1"
  - generated_at: epoch
  - health: ok | degraded
  - counts: {alta, media, bassa}
  - new_urgent: # alert con severity ≥ alta aggiornati nelle ultime 5 min (badge applet)
  - last_ioc_sync: epoch
  - last_match_run: epoch
  - alerts: [{id, severity, ioc:{...}, target:{...}, first_seen, last_seen, count}] (max 20)
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path

from . import severity

SCHEMA_ID = "auditd-applet.snapshot/1"
MAX_ALERTS = 20


def build(events_con: sqlite3.Connection, iocs_con: sqlite3.Connection) -> dict:
    now = time.time()
    counts = {"alta": 0, "media": 0, "bassa": 0}
    for row in events_con.execute(
        "SELECT severity, COUNT(*) AS c FROM alerts WHERE state = 'open' GROUP BY severity"):
        counts[severity.LABELS.get(row["severity"], "bassa")] = row["c"]

    urgent_cutoff = now - 5 * 60
    new_urgent = events_con.execute(
        "SELECT COUNT(*) FROM alerts WHERE severity >= 2 AND last_seen > ? AND state='open'",
        (urgent_cutoff,)).fetchone()[0]

    # target_kind/target_value sono stati aggiunti in migration v2: query compatibile con v1
    cols = {r[1] for r in events_con.execute("PRAGMA table_info(alerts)").fetchall()}
    has_target = "target_kind" in cols and "target_value" in cols
    target_sel = ", target_kind, target_value" if has_target else ""

    alerts = []
    for row in events_con.execute(
        f"""SELECT id, severity, ioc_type, ioc_value, ioc_class, ioc_confidence,
                   ioc_sources, first_seen, last_seen, count{target_sel}
            FROM alerts WHERE state = 'open'
            ORDER BY severity DESC, last_seen DESC LIMIT ?""", (MAX_ALERTS,)):
        payload = {
            "id": row["id"],
            "severity": severity.LABELS.get(row["severity"], "bassa"),
            "ioc": {"type": row["ioc_type"], "value": row["ioc_value"],
                    "class": row["ioc_class"], "confidence": row["ioc_confidence"],
                    "sources": row["ioc_sources"]},
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
            "count": row["count"],
        }
        if has_target:
            payload["target"] = {
                "kind": row["target_kind"],      # 'dst_ip' | 'src_ip' | 'domain' | 'sha256'
                "value": row["target_value"],
            }
        alerts.append(payload)

    last_ioc_sync = _get_meta_float(iocs_con, "sync.last_success")
    last_match = _get_meta_float(events_con, "matcher.last_run_at")
    health = _get_meta(events_con, "health", "ok") or "ok"
    # degraded se IOC sync > 24h o matcher inattivo da > 15 min
    if last_ioc_sync and (now - last_ioc_sync) > 86400:
        health = "degraded"
    if last_match and (now - last_match) > 900:
        health = "degraded"

    return {
        "schema": SCHEMA_ID,
        "generated_at": now,
        "health": health,
        "counts": counts,
        "new_urgent": new_urgent,
        "last_ioc_sync": last_ioc_sync,
        "last_match_run": last_match,
        "alerts": alerts,
    }


def write_atomic(snapshot: dict, dest: Path) -> None:
    """Scrive dest.tmp + os.replace(dest.tmp, dest). La dir contenitore deve essere writable."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(snapshot, f, ensure_ascii=False)
    os.chmod(tmp, 0o644)             # applet (utente normale) legge
    os.replace(tmp, dest)


# ────────── helpers ──────────
def _get_meta(con: sqlite3.Connection, key: str, default: str | None = None) -> str | None:
    row = con.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def _get_meta_float(con: sqlite3.Connection, key: str) -> float | None:
    v = _get_meta(con, key)
    try:
        return float(v) if v is not None else None
    except (TypeError, ValueError):
        return None
