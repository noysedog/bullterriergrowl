"""Sorgente IOC: abuse.ch URLhaus.

Scarica `recent/limit/<N>` (default 1000) e per ogni URL malevolo genera un IOC `domain`
sull'host. Non facciamo match su URL interi (perimetro escluso dalla spec §Perimetro escluso).

Confidence policy: 90 se `url_status=online`, 50 se `offline`.
Scadenza: `last_seen + 90 giorni`.
"""
from __future__ import annotations

import datetime as _dt
import logging
from typing import Iterable, Iterator

from .. import http, normalize
from ..base import IOC

log = logging.getLogger(__name__)

_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/{n}/"


def _parse_ts(s: str | None) -> float | None:
    if not s:
        return None
    # URLhaus: "2026-12-20 15:43:05 UTC"
    try:
        return _dt.datetime.strptime(s, "%Y-%m-%d %H:%M:%S %Z").replace(tzinfo=_dt.timezone.utc).timestamp()
    except ValueError:
        try:
            return _dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None


class UrlhausSource:
    name = "abuse.ch:urlhaus"

    def __init__(self, auth_key: str, *, limit: int = 1000) -> None:
        self._key = auth_key
        self._limit = max(1, min(limit, 1000))

    def fetch(self) -> Iterator[IOC]:
        resp = http.request("GET", _URL.format(n=self._limit), auth_key=self._key)
        # rate-limit log informativo, poi silenzio
        rem = resp.headers.get("x-ratelimit-remaining")
        if rem:
            log.info("urlhaus X-RateLimit-Remaining=%s", rem)
        data = resp.json() or {}
        if data.get("query_status") != "ok":
            raise RuntimeError(f"urlhaus query_status={data.get('query_status')}")
        for row in data.get("urls") or []:
            yield from self._to_iocs(row)

    def _to_iocs(self, row: dict) -> Iterable[IOC]:
        host = row.get("host")
        status = (row.get("url_status") or "").lower()
        last_s = _parse_ts(row.get("date_added"))
        confidence = 90 if status == "online" else 50
        expires = (last_s + 90 * 86400) if last_s else None
        tags = tuple(row.get("tags") or ())
        threat = row.get("threat") or None

        # il campo `host` può essere un dominio o un IP: proviamo entrambi
        dom = normalize.normalize_domain(host) if host else None
        if dom:
            yield IOC(type="domain", value=dom, confidence=confidence,
                      first_seen=last_s, last_seen=last_s, expires_at=expires,
                      malware=threat, tags=tags)
            return
        ip = normalize.normalize_ip(host) if host else None
        if ip:
            yield IOC(type="ip", value=ip, confidence=confidence,
                      first_seen=last_s, last_seen=last_s, expires_at=expires,
                      malware=threat, tags=tags)
