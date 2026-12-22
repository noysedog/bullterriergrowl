"""Validazione e normalizzazione di valori IOC.

Scarta:
- IP privati / loopback / link-local / multicast (coerente con sezione §gravità della spec).
- Domini non validi, TLD di uso locale (.local, .lan, .home.arpa).
- Hash di lunghezza errata.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_LOCAL_SUFFIX = (".local", ".lan", ".home.arpa", ".internal", ".corp")

_HASH_LEN = {"md5": 32, "sha1": 40, "sha256": 64}
_HEX = re.compile(r"^[0-9a-f]+$")

# Esclusioni allineate alla sezione §Regole iptables (spec M1): RFC1918, loopback, link-local,
# multicast, unspecified. NOT in `is_private` perché in Python 3.12+ quella categoria include
# anche i range di documentazione (TEST-NET), che un feed reale non pubblica ma le fixture usano.
_EXCLUDE_V4 = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("0.0.0.0/32"),
]
_EXCLUDE_V6 = [
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("::/128"),
]


def _is_excluded(addr) -> bool:
    nets = _EXCLUDE_V4 if addr.version == 4 else _EXCLUDE_V6
    return any(addr in n for n in nets)


def normalize_ip(raw: str) -> str | None:
    """Ritorna la forma canonica di un IP non-locale; None se locale/multicast/non valido.

    Accetta anche formati `IP:port` (ThreatFox) estraendo solo l'IP.
    """
    if not raw:
        return None
    s = str(raw).strip()
    if s.startswith("["):
        end = s.find("]")
        if end > 0:
            s = s[1:end]
    elif s.count(":") == 1 and "." in s:
        s = s.split(":", 1)[0]
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return None
    if _is_excluded(addr):
        return None
    return addr.compressed


def normalize_domain(raw: str) -> str | None:
    if not raw:
        return None
    s = str(raw).strip().lower().rstrip(".")
    # strip di eventuale porta "dominio:443"
    if ":" in s and "/" not in s:
        s = s.split(":", 1)[0]
    if s.endswith(_LOCAL_SUFFIX):
        return None
    # dominio "nudo", no IP
    try:
        ipaddress.ip_address(s)
        return None                                      # è un IP, non un dominio
    except ValueError:
        pass
    if not _DOMAIN_RE.match(s):
        return None
    return s


def domain_from_url(raw: str) -> str | None:
    if not raw:
        return None
    try:
        u = urlsplit(raw if "://" in raw else "http://" + raw)
    except ValueError:
        return None
    host = (u.hostname or "").lower()
    return normalize_domain(host)


def normalize_hash(raw: str, kind: str) -> str | None:
    if not raw or kind not in _HASH_LEN:
        return None
    s = str(raw).strip().lower()
    if len(s) != _HASH_LEN[kind] or not _HEX.match(s):
        return None
    return s
