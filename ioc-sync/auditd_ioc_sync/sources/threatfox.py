"""Sorgente IOC: abuse.ch ThreatFox.

POST JSON {"query":"get_iocs","days":N} → ritorna IOC con confidence_level 0-100.
Supporta 6 tipi: ip:port, url, domain, md5_hash, sha1_hash, sha256_hash.
Scadenza: last_seen + 30 giorni (ThreatFox ruota aggressivamente).
"""
from __future__ import annotations

import datetime as _dt
import logging
from typing import Iterator

from .. import http, normalize
from ..base import IOC

log = logging.getLogger(__name__)

_URL = "https://threatfox-api.abuse.ch/api/v1/"

_TYPE_MAP = {
    "ip:port":     ("ip",     normalize.normalize_ip),
    "url":         ("url",    normalize.domain_from_url),       # convertiamo URL → dominio per matching
    "domain":      ("domain", normalize.normalize_domain),
    "md5_hash":    ("md5",    lambda v: normalize.normalize_hash(v, "md5")),
    "sha1_hash":   ("sha1",   lambda v: normalize.normalize_hash(v, "sha1")),
    "sha256_hash": ("sha256", lambda v: normalize.normalize_hash(v, "sha256")),
}


def _parse_ts(s: str | None) -> float | None:
    if not s:
        return None
    try:
        return _dt.datetime.strptime(s, "%Y-%m-%d %H:%M:%S %Z").replace(tzinfo=_dt.timezone.utc).timestamp()
    except ValueError:
        return None


class ThreatfoxSource:
    name = "abuse.ch:threatfox"

    def __init__(self, auth_key: str, *, days: int = 3) -> None:
        self._key = auth_key
        self._days = max(1, min(days, 7))

    def fetch(self) -> Iterator[IOC]:
        resp = http.request("POST", _URL, auth_key=self._key, json_body={"query": "get_iocs", "days": self._days})
        data = resp.json() or {}
        if data.get("query_status") != "ok":
            raise RuntimeError(f"threatfox query_status={data.get('query_status')}")
        for row in data.get("data") or []:
            entry = self._to_ioc(row)
            if entry is not None:
                yield entry

    def _to_ioc(self, row: dict) -> IOC | None:
        kind = row.get("ioc_type")
        mapping = _TYPE_MAP.get(kind)
        if mapping is None:
            return None
        type_name, normfn = mapping
        if kind == "url":
            # per tipo "url" l'IOC normalizzato è il dominio → cambia type di conseguenza
            value = normfn(row.get("ioc") or "")
            type_name = "domain"
        else:
            value = normfn(row.get("ioc") or "")
        if not value:
            return None
        try:
            conf = int(row.get("confidence_level", 50))
        except (TypeError, ValueError):
            conf = 50
        conf = max(0, min(100, conf))
        first_s = _parse_ts(row.get("first_seen"))
        last_s = _parse_ts(row.get("last_seen")) or first_s
        expires = (last_s + 30 * 86400) if last_s else None
        malware = row.get("malware_printable") or row.get("malware") or None
        tags = tuple(row.get("tags") or ())
        return IOC(type=type_name, value=value, confidence=conf,
                   first_seen=first_s, last_seen=last_s, expires_at=expires,
                   malware=malware, tags=tags)
