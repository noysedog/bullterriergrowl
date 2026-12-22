"""Sorgente IOC: abuse.ch Feodo Tracker.

Feed JSON pubblico (chiave facoltativa) — lista di IP C2 attivi e recenti.
Confidence: 100 online, 20 offline. Scadenza: 7 giorni dopo last_online se offline, altrimenti None.
"""
from __future__ import annotations

import datetime as _dt
import logging
from typing import Iterator

from .. import http, normalize
from ..base import IOC

log = logging.getLogger(__name__)

_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"


def _parse_dt(s: str | None) -> float | None:
    if not s:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return _dt.datetime.strptime(s, fmt).replace(tzinfo=_dt.timezone.utc).timestamp()
        except ValueError:
            continue
    return None


class FeodoSource:
    name = "abuse.ch:feodo"

    def __init__(self, auth_key: str | None = None) -> None:
        self._key = auth_key                             # Feodo è pubblico; la chiave non è richiesta.

    def fetch(self) -> Iterator[IOC]:
        resp = http.request("GET", _URL, auth_key=self._key)
        data = resp.json() or []
        for row in data:
            ip = normalize.normalize_ip(row.get("ip_address") or "")
            if not ip:
                continue
            status = (row.get("status") or "").lower()
            confidence = 100 if status == "online" else 20
            first_s = _parse_dt(row.get("first_seen"))
            last_s = _parse_dt(row.get("last_online")) or first_s
            expires = None if status == "online" else ((last_s + 7 * 86400) if last_s else None)
            yield IOC(type="ip", value=ip, confidence=confidence,
                      first_seen=first_s, last_seen=last_s, expires_at=expires,
                      malware=row.get("malware") or None,
                      tags=tuple(filter(None, [row.get("as_name"), row.get("country")])))
