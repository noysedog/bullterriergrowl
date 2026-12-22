"""Caricamento config matcher: allowlist.conf + response.conf.

allowlist.conf — valori da NON matchare mai. Una riga per valore. Linee che iniziano con `#` ignorate.
  Formato: `tipo valore` (es. `domain github.com`, `ip 8.8.8.8`, `sha256 abc...`).
  Il tipo deve essere uno di: ip | domain | sha256 | md5 | sha1 | url.

response.conf — policy di risposta attiva. File INI-like con una sezione [response]:
  mode = off | dry-run | enforce
  min_severity = alta | media | bassa    (ignorato in M4 che è off di default)
  default_ttl_sec = 86400
Nella prima versione il matcher si ferma a `proposed`; `enforce` sarà implementato in fase 2.
"""
from __future__ import annotations

import configparser
import logging
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class ResponsePolicy:
    mode: str = "off"                # off | dry-run | enforce
    min_severity: str = "alta"       # bassa | media | alta
    default_ttl_sec: int = 86400


@dataclass
class Allowlist:
    entries: set[tuple[str, str]] = field(default_factory=set)

    def contains(self, typ: str, value: str) -> bool:
        if (typ, value) in self.entries:
            return True
        # per i domini, consideriamo anche i genitori: se `example.com` è in allowlist,
        # anche `sub.example.com` lo è.
        if typ == "domain":
            parts = value.split(".")
            for i in range(1, len(parts) - 1):
                parent = ".".join(parts[i:])
                if ("domain", parent) in self.entries:
                    return True
        return False


_ALLOW_PATH = "/etc/auditd-applet/allowlist.conf"
_RESP_PATH = "/etc/auditd-applet/response.conf"


def load_allowlist(path: str | Path = _ALLOW_PATH) -> Allowlist:
    p = Path(path)
    out = Allowlist()
    # p.exists() e read_text() possono sollevare PermissionError se la dir è 0750 e l'utente
    # chiamante non è nel gruppo. In quel caso applichiamo la default (allowlist vuota).
    try:
        if not p.exists():
            return out
        text = p.read_text()
    except (OSError, PermissionError) as e:
        log.warning("allowlist %s non leggibile (%s): uso default vuota", p, e)
        return out
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        typ, val = parts[0].lower(), parts[1].strip().lower()
        if typ not in {"ip", "domain", "sha256", "md5", "sha1", "url"}:
            continue
        out.entries.add((typ, val))
    return out


def load_response_policy(path: str | Path = _RESP_PATH) -> ResponsePolicy:
    p = Path(path)
    try:
        if not p.exists():
            return ResponsePolicy()             # tutto default: off
        text = p.read_text()
    except (OSError, PermissionError) as e:
        log.warning("response.conf %s non leggibile (%s): uso default mode=off", p, e)
        return ResponsePolicy()
    cfg = configparser.ConfigParser()
    try:
        cfg.read_string(text)
    except configparser.Error:
        return ResponsePolicy()
    sec = cfg["response"] if cfg.has_section("response") else {}
    mode = str(sec.get("mode", "off")).strip().lower()
    if mode not in {"off", "dry-run", "enforce"}:
        mode = "off"
    min_sev = str(sec.get("min_severity", "alta")).strip().lower()
    if min_sev not in {"bassa", "media", "alta"}:
        min_sev = "alta"
    try:
        ttl = int(sec.get("default_ttl_sec", 86400))
    except (TypeError, ValueError):
        ttl = 86400
    return ResponsePolicy(mode=mode, min_severity=min_sev, default_ttl_sec=ttl)
