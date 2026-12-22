"""Caricamento chiavi API da file `nome: valore` per riga.

Default: /etc/auditd-applet/ioc-source.conf (0640 root:audapp).
Override: variabile d'ambiente AUDAPP_IOC_KEY_FILE.
"""
from __future__ import annotations

import os
from pathlib import Path

DEFAULT_PATH = "/etc/auditd-applet/ioc-source.conf"


def load_keys(path: str | os.PathLike | None = None) -> dict[str, str]:
    p = Path(path or os.environ.get("AUDAPP_IOC_KEY_FILE") or DEFAULT_PATH)
    if not p.exists():
        raise FileNotFoundError(f"file chiavi assente: {p} (vedi docs/M3-note.md)")
    out: dict[str, str] = {}
    for raw in p.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        name, value = line.split(":", 1)
        out[name.strip().lower()] = value.strip()
    return out
